using System.Reflection.PortableExecutable;
using System.Buffers.Binary;
using System.IO.Compression;
using System.Text;

namespace KeySecurity.Ngav;

/// <summary>Analyse statique d'un exécutable Windows (PE) : on regarde la structure sans l'exécuter.</summary>
public static class StaticAnalyzer
{
    public const double HighEntropyThreshold = 7.2;
    private const int MinSectionSizeForEntropy = 1024;

    private static readonly string[] PackerSectionNames =
        ["UPX0", "UPX1", "UPX2", ".aspack", ".petite", ".themida", ".vmp0", ".vmp1"];

    /// <summary>Entropie de Shannon : 0 = tout identique, 8 = parfaitement aléatoire.</summary>
    public static double ShannonEntropy(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty) return 0;

        Span<int> counts = stackalloc int[256];
        foreach (var b in data) counts[b]++;

        double entropy = 0;
        foreach (var count in counts)
        {
            if (count == 0) continue;
            var p = (double)count / data.Length;
            entropy -= p * Math.Log2(p);
        }
        return entropy;
    }

    /// <summary>Retourne les indices trouvés. Ne plante jamais sur un fichier mal formé.</summary>
    public static IReadOnlyList<DetectionSignal> Analyze(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        var signals = new List<DetectionSignal>();

        if (IsPe(data))
            signals.AddRange(AnalyzePe(data));
        else if (IsElf(data))
            signals.AddRange(AnalyzeElf(data));

        signals.AddRange(AnalyzeOfficeMacros(data));
        return signals;
    }

    private static bool IsPe(ReadOnlySpan<byte> data) =>
        data.Length >= 2 && data[0] == (byte)'M' && data[1] == (byte)'Z';

    private static bool IsElf(ReadOnlySpan<byte> data) =>
        data.Length >= 4 && data[0] == 0x7f && data[1] == (byte)'E' && data[2] == (byte)'L' && data[3] == (byte)'F';

    private static IReadOnlyList<DetectionSignal> AnalyzePe(byte[] data)
    {

        PEHeaders headers;
        try
        {
            using var stream = new MemoryStream(data);
            headers = new PEHeaders(stream);
        }
        catch (Exception ex) when (ex is BadImageFormatException or InvalidOperationException or IOException)
        {
            return [new DetectionSignal("malformed_pe", 0.2, "static")];
        }

        var signals = new List<DetectionSignal>();

        var fileEntropy = ShannonEntropy(data);
        if (fileEntropy > HighEntropyThreshold)
            signals.Add(new DetectionSignal("high_entropy_file", 0.2, "static", fileEntropy.ToString("F2")));

        string? worstSection = null;
        double worstEntropy = 0;

        foreach (var section in headers.SectionHeaders)
        {
            var characteristics = section.SectionCharacteristics;
            if (characteristics.HasFlag(SectionCharacteristics.MemWrite) &&
                characteristics.HasFlag(SectionCharacteristics.MemExecute))
                signals.Add(new DetectionSignal("writable_executable_section", 0.35, "static", section.Name));

            if (PackerSectionNames.Contains(section.Name, StringComparer.OrdinalIgnoreCase))
                signals.Add(new DetectionSignal("known_packer_section", 0.3, "static", section.Name));

            // On garde la section la plus "mélangée", en vérifiant qu'elle tient dans le fichier
            var start = section.PointerToRawData;
            if (start < 0 || start >= data.Length) continue;
            var size = Math.Min(section.SizeOfRawData, data.Length - start);
            if (size < MinSectionSizeForEntropy) continue;

            var entropy = ShannonEntropy(data.AsSpan(start, size));
            if (entropy > worstEntropy)
            {
                worstEntropy = entropy;
                worstSection = section.Name;
            }
        }

        if (worstSection is not null && worstEntropy > HighEntropyThreshold)
            signals.Add(new DetectionSignal("high_entropy_section", 0.25, "static",
                $"{worstSection}={worstEntropy:F2}"));

        return signals;
    }

    private static IReadOnlyList<DetectionSignal> AnalyzeElf(byte[] data)
    {
        if (data.Length < 16 || data[4] is not (1 or 2) || data[5] is not (1 or 2))
            return [new DetectionSignal("malformed_elf", 0.2, "static")];

        var is64Bit = data[4] == 2;
        var littleEndian = data[5] == 1;
        var headerSize = is64Bit ? 64 : 52;
        if (data.Length < headerSize)
            return [new DetectionSignal("malformed_elf", 0.2, "static")];

        var programHeaderOffset = is64Bit
            ? ReadUInt64(data.AsSpan(32, 8), littleEndian)
            : ReadUInt32(data.AsSpan(28, 4), littleEndian);
        var programHeaderEntrySize = ReadUInt16(data.AsSpan(is64Bit ? 54 : 42, 2), littleEndian);
        var programHeaderCount = ReadUInt16(data.AsSpan(is64Bit ? 56 : 44, 2), littleEndian);
        var minimumEntrySize = is64Bit ? 56 : 32;
        if (programHeaderCount > 0 &&
            (programHeaderEntrySize < minimumEntrySize || programHeaderOffset > (ulong)data.Length ||
             (ulong)programHeaderCount * programHeaderEntrySize > (ulong)data.Length - programHeaderOffset))
            return [new DetectionSignal("malformed_elf", 0.2, "static")];

        var signals = new List<DetectionSignal>();
        var entropy = ShannonEntropy(data);
        if (entropy > HighEntropyThreshold)
            signals.Add(new DetectionSignal("high_entropy_file", 0.2, "static", entropy.ToString("F2")));

        for (var index = 0; index < programHeaderCount; index++)
        {
            var entryOffset = checked((int)(programHeaderOffset + (ulong)index * programHeaderEntrySize));
            var entry = data.AsSpan(entryOffset, programHeaderEntrySize);
            var type = ReadUInt32(entry[..4], littleEndian);
            var flags = ReadUInt32(entry.Slice(is64Bit ? 4 : 24, 4), littleEndian);
            const uint loadSegment = 1;
            const uint execute = 1;
            const uint write = 2;
            if (type == loadSegment && (flags & (execute | write)) == (execute | write))
                signals.Add(new DetectionSignal("writable_executable_segment", 0.35, "static", $"program_header={index}"));

            var fileOffset = is64Bit
                ? ReadUInt64(entry.Slice(8, 8), littleEndian)
                : ReadUInt32(entry.Slice(4, 4), littleEndian);
            var fileSize = is64Bit
                ? ReadUInt64(entry.Slice(32, 8), littleEndian)
                : ReadUInt32(entry.Slice(16, 4), littleEndian);
            if (type != loadSegment || fileSize < MinSectionSizeForEntropy || fileOffset >= (ulong)data.Length)
                continue;

            var size = (int)Math.Min(fileSize, (ulong)data.Length - fileOffset);
            if (ShannonEntropy(data.AsSpan((int)fileOffset, size)) > HighEntropyThreshold)
                signals.Add(new DetectionSignal("high_entropy_elf_segment", 0.25, "static", $"program_header={index}"));
        }

        return signals;
    }

    private static IReadOnlyList<DetectionSignal> AnalyzeOfficeMacros(byte[] data)
    {
        // Les formats OOXML sont des ZIP. On lit seulement le répertoire et le projet VBA, sans extraire ni exécuter.
        if (data.Length >= 4 && data[0] == (byte)'P' && data[1] == (byte)'K')
        {
            try
            {
                using var stream = new MemoryStream(data, writable: false);
                using var archive = new ZipArchive(stream, ZipArchiveMode.Read, leaveOpen: false);
                var project = archive.Entries.FirstOrDefault(entry =>
                    entry.FullName.EndsWith("vbaProject.bin", StringComparison.OrdinalIgnoreCase));
                if (project is null)
                    return [];

                var signals = new List<DetectionSignal>
                {
                    new("office_vba_project", 0.2, "static", project.FullName)
                };
                if (project.Length is > 0 and <= 8 * 1024 * 1024)
                {
                    using var projectStream = project.Open();
                    using var buffer = new MemoryStream((int)project.Length);
                    projectStream.CopyTo(buffer);
                    AddMacroAutoRunSignals(buffer.ToArray(), signals, project.FullName);
                }
                return signals;
            }
            catch (Exception ex) when (ex is InvalidDataException or IOException or ArgumentException)
            {
                return [];
            }
        }

        // Les anciens documents OLE sont reconnus comme contenant du VBA uniquement si des marqueurs concordent.
        ReadOnlySpan<byte> oleMagic = [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];
        if (!data.AsSpan().StartsWith(oleMagic))
            return [];

        var contents = Encoding.Latin1.GetString(data);
        if (!contents.Contains("_VBA_PROJECT", StringComparison.OrdinalIgnoreCase) &&
            !contents.Contains("VBA/", StringComparison.OrdinalIgnoreCase))
            return [];

        var oleSignals = new List<DetectionSignal>
        {
            new("ole_vba_project", 0.2, "static")
        };
        AddMacroAutoRunSignals(data, oleSignals, "OLE VBA project");
        return oleSignals;
    }

    private static void AddMacroAutoRunSignals(byte[] data, List<DetectionSignal> signals, string source)
    {
        var ascii = Encoding.Latin1.GetString(data);
        var unicode = Encoding.Unicode.GetString(data);
        var contents = ascii + "\n" + unicode;
        var autoRunNames = new[] { "AutoOpen", "Auto_Open", "Document_Open", "Workbook_Open", "AutoClose" };
        var found = autoRunNames.Where(name => contents.Contains(name, StringComparison.OrdinalIgnoreCase)).ToArray();
        if (found.Length > 0)
            signals.Add(new DetectionSignal("office_macro_auto_run", 0.35, "heuristic", $"{source}:{string.Join(',', found)}"));

        var dangerous = new[] { "CreateObject", "Shell(", "WScript.Shell", "URLDownloadToFile", "PowerShell" };
        var matches = dangerous.Where(name => contents.Contains(name, StringComparison.OrdinalIgnoreCase)).ToArray();
        if (matches.Length >= 2)
            signals.Add(new DetectionSignal("office_macro_suspicious_operations", 0.4, "heuristic", string.Join(',', matches)));
    }

    private static ushort ReadUInt16(ReadOnlySpan<byte> bytes, bool littleEndian) =>
        littleEndian ? BinaryPrimitives.ReadUInt16LittleEndian(bytes) : BinaryPrimitives.ReadUInt16BigEndian(bytes);

    private static uint ReadUInt32(ReadOnlySpan<byte> bytes, bool littleEndian) =>
        littleEndian ? BinaryPrimitives.ReadUInt32LittleEndian(bytes) : BinaryPrimitives.ReadUInt32BigEndian(bytes);

    private static ulong ReadUInt64(ReadOnlySpan<byte> bytes, bool littleEndian) =>
        littleEndian ? BinaryPrimitives.ReadUInt64LittleEndian(bytes) : BinaryPrimitives.ReadUInt64BigEndian(bytes);
}
