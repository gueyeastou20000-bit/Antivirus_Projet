using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Text;
using KeySecurity.Contracts.Sandbox;

namespace KeySecurity.Sandbox;

/// <summary>Lecture de la table d'imports d'un PE : quelles fonctions Windows le programme déclare utiliser.</summary>
public static class PeImportAnalyzer
{
    private const int MaxDescriptors = 512;
    private const int MaxFunctions = 8192;
    private const int MaxNameBytes = 256;

    public static IReadOnlyList<string> ReadImportedFunctions(PEReader peReader)
    {
        ArgumentNullException.ThrowIfNull(peReader);
        var names = new List<string>();
        var header = peReader.PEHeaders.PEHeader;
        if (header is null)
            return names;

        var directory = header.ImportTableDirectory;
        if (directory.Size == 0 || directory.RelativeVirtualAddress == 0)
            return names;

        var is64Bit = header.Magic == PEMagic.PE32Plus;
        var table = peReader.GetSectionData(directory.RelativeVirtualAddress);
        if (table.Length == 0)
            return names;

        var reader = table.GetReader();
        for (var i = 0; i < MaxDescriptors && reader.RemainingBytes >= 20 && names.Count < MaxFunctions; i++)
        {
            var originalFirstThunk = reader.ReadUInt32();
            reader.ReadUInt32(); // horodatage
            reader.ReadUInt32(); // chaînage
            var nameRva = reader.ReadUInt32();
            var firstThunk = reader.ReadUInt32();
            if (originalFirstThunk == 0 && nameRva == 0 && firstThunk == 0)
                break;

            var thunkRva = originalFirstThunk != 0 ? originalFirstThunk : firstThunk;
            ReadThunks(peReader, (int)thunkRva, is64Bit, names);
        }
        return names;
    }

    private static void ReadThunks(PEReader peReader, int thunkRva, bool is64Bit, List<string> names)
    {
        var block = peReader.GetSectionData(thunkRva);
        if (block.Length == 0)
            return;

        var reader = block.GetReader();
        var entrySize = is64Bit ? 8 : 4;
        while (reader.RemainingBytes >= entrySize && names.Count < MaxFunctions)
        {
            ulong entry = is64Bit ? reader.ReadUInt64() : reader.ReadUInt32();
            if (entry == 0)
                break;

            var byOrdinal = is64Bit ? (entry & 0x8000000000000000UL) != 0 : (entry & 0x80000000UL) != 0;
            if (byOrdinal)
                continue;

            var nameBlock = peReader.GetSectionData((int)(entry & 0x7FFFFFFF));
            if (nameBlock.Length < 3)
                continue;

            var nameReader = nameBlock.GetReader();
            nameReader.ReadUInt16(); // indice
            var name = ReadAsciiZ(ref nameReader);
            if (name.Length > 0)
                names.Add(name);
        }
    }

    private static string ReadAsciiZ(ref BlobReader reader)
    {
        var builder = new StringBuilder();
        while (reader.RemainingBytes > 0 && builder.Length < MaxNameBytes)
        {
            var b = reader.ReadByte();
            if (b == 0)
                break;
            builder.Append((char)b);
        }
        return builder.ToString();
    }
}

/// <summary>
/// Règles heuristiques sur les fonctions importées. Ce sont des indices, pas des preuves :
/// des outils légitimes (débogueurs, antivirus, installeurs) utilisent aussi ces fonctions.
/// </summary>
public static class ImportRules
{
    public static IReadOnlyList<SandboxIndicator> Evaluate(IReadOnlyCollection<string> importedFunctions)
    {
        ArgumentNullException.ThrowIfNull(importedFunctions);
        var indicators = new List<SandboxIndicator>();
        if (importedFunctions.Count == 0)
            return indicators;

        var names = Normalize(importedFunctions);
        bool Has(string name) => names.Contains(name);
        bool HasAny(params string[] candidates) => candidates.Any(Has);

        // Injection de code dans un autre processus, ou remplacement de son contenu.
        var injection = Has("VirtualAllocEx") && Has("WriteProcessMemory")
            && HasAny("CreateRemoteThread", "NtCreateThreadEx", "QueueUserAPC", "SetThreadContext");
        var hollowing = HasAny("NtUnmapViewOfSection", "ZwUnmapViewOfSection") && Has("WriteProcessMemory")
            && HasAny("SetThreadContext", "ResumeThread");
        if (injection || hollowing)
            indicators.Add(new("pe_api_process_injection", 0.45, "Importe des fonctions d'injection de code dans un autre processus."));

        // Capture du clavier.
        if (Has("SetWindowsHookEx") || (Has("GetAsyncKeyState") && Has("GetForegroundWindow")))
            indicators.Add(new("pe_api_keylogging", 0.35, "Importe des fonctions de capture des frappes clavier."));

        // Chiffrement + parcours de fichiers + renommage ou suppression : profil de rançongiciel.
        if (HasAny("CryptEncrypt", "BCryptEncrypt", "CryptGenKey", "BCryptGenerateSymmetricKey")
            && Has("FindFirstFile") && Has("FindNextFile") && HasAny("MoveFile", "MoveFileEx", "DeleteFile"))
            indicators.Add(new("pe_api_ransomware_pattern", 0.30, "Combine chiffrement, parcours de fichiers et renommage ou suppression."));

        // Téléchargeur : récupère un fichier distant puis lance un programme.
        var downloads = HasAny("URLDownloadToFile", "URLDownloadToCacheFile")
            || (Has("InternetOpen") && Has("InternetReadFile")) || (Has("WinHttpOpen") && Has("WinHttpReadData"));
        if (downloads && HasAny("WinExec", "CreateProcess", "ShellExecute"))
            indicators.Add(new("pe_api_downloader", 0.20, "Importe de quoi télécharger un fichier puis l'exécuter."));

        // Plusieurs techniques de détection de débogueur : un seul appel est courant dans les programmes légitimes.
        var antiDebug = new[] { "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "OutputDebugString", "NtQueryInformationProcess", "NtSetInformationThread" }
            .Count(Has);
        if (antiDebug >= 3)
            indicators.Add(new("pe_api_antidebug", 0.10, "Importe plusieurs fonctions de détection de débogueur."));

        // Presque aucun import, sauf de quoi charger le reste à l'exécution : typique d'un chargeur ou d'un programme compressé.
        if (importedFunctions.Count <= 4 && Has("GetProcAddress") && HasAny("LoadLibrary", "LoadLibraryEx"))
            indicators.Add(new("pe_api_dynamic_resolution", 0.30, "Très peu d'imports, résolution des fonctions à l'exécution."));

        return indicators;
    }

    /// <summary>Ramène CreateFileW, CreateFileA et CreateFile au même nom.</summary>
    private static HashSet<string> Normalize(IEnumerable<string> functions)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var function in functions)
        {
            set.Add(function);
            if (function.Length > 4 && (function[^1] == 'A' || function[^1] == 'W')
                && (char.IsLower(function[^2]) || function[^2] == 'x'))
                set.Add(function[..^1]);
        }
        return set;
    }
}
