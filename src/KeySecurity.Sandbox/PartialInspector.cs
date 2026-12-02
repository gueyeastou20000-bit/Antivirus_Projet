using System.Buffers.Binary;
using System.Text;
using KeySecurity.Contracts.Sandbox;

namespace KeySecurity.Sandbox;

/// <summary>
/// Inspection d'un début de fichier (fichier encore en cours de téléchargement).
/// Ne conclut que sur ce qui est déjà présent : un en-tête incomplet n'est jamais un indice.
/// </summary>
public static class PartialInspector
{
    private const int MaxZipEntries = 1000;
    private const int MaxPeHeaderOffset = 0x100000;
    private const int MaxSections = 96;
    private const uint ZipLocalHeaderSignature = 0x04034B50;
    private const uint SectionExecute = 0x20000000;
    private const uint SectionWrite = 0x80000000;

    private static readonly byte[] EicarSignature = Encoding.ASCII.GetBytes(
        string.Concat("X5O!P%@AP[4\\PZX54(P^)7CC)7}$", "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!", "$H+H*"));

    private static readonly HashSet<string> PackerSectionNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "UPX0", "UPX1", "UPX2", ".aspack", ".adata", ".themida", ".vmp0", ".vmp1", ".petite", ".mpress1", ".mpress2"
    };

    public static IReadOnlyList<SandboxIndicator> Inspect(byte[] data, int length, string fileName)
    {
        ArgumentNullException.ThrowIfNull(data);
        length = Math.Clamp(length, 0, data.Length);
        var span = new ReadOnlySpan<byte>(data, 0, length);
        var indicators = new List<SandboxIndicator>();

        if (span.IndexOf(EicarSignature.AsSpan()) >= 0)
        {
            indicators.Add(new("eicar_test_file", 1.0, "Fichier de test antivirus standard EICAR."));
            return indicators;
        }

        var format = FileFormatDetector.Detect(span, fileName);

        if (ExtensionRules.HasDoubleExtension(fileName))
            indicators.Add(new("double_extension", 0.50, "Le nom cache une extension exécutable derrière une extension de document."));
        if (ExtensionRules.IsExtensionMismatch(format, fileName))
            indicators.Add(new("extension_mismatch", 0.60, $"Le contenu est de type {format} mais le nom annonce un document ou une image."));

        switch (format)
        {
            case DetectedFormat.Pe:
                InspectPeHeader(span, indicators);
                break;
            case DetectedFormat.Zip:
                indicators.AddRange(ZipNameRules.Inspect(ScanZipLocalHeaders(span)));
                break;
            case DetectedFormat.Script:
                indicators.Add(new("script_executable_format", 0.10, "Script exécutable : une analyse comportementale est recommandée."));
                break;
        }
        return indicators;
    }

    private static void InspectPeHeader(ReadOnlySpan<byte> span, List<SandboxIndicator> indicators)
    {
        if (span.Length < 0x40)
            return;

        var peOffset = BinaryPrimitives.ReadInt32LittleEndian(span.Slice(0x3C, 4));
        if (peOffset < 0x40 || peOffset > MaxPeHeaderOffset)
        {
            indicators.Add(new("pe_malformed", 0.30, "Décalage de l'en-tête PE invalide."));
            return;
        }
        if (span.Length < peOffset + 24)
            return; // en-tête pas encore arrivé

        if (span[peOffset] != 0x50 || span[peOffset + 1] != 0x45 || span[peOffset + 2] != 0 || span[peOffset + 3] != 0)
        {
            indicators.Add(new("pe_malformed", 0.30, "Signature PE absente à l'endroit annoncé."));
            return;
        }

        int sectionCount = BinaryPrimitives.ReadUInt16LittleEndian(span.Slice(peOffset + 6, 2));
        int optionalHeaderSize = BinaryPrimitives.ReadUInt16LittleEndian(span.Slice(peOffset + 20, 2));
        if (sectionCount == 0 || sectionCount > MaxSections)
        {
            indicators.Add(new("pe_malformed", 0.30, "Nombre de sections PE invalide."));
            return;
        }

        var tableStart = peOffset + 24 + optionalHeaderSize;
        var rwx = false;
        string? packer = null;
        for (var i = 0; i < sectionCount; i++)
        {
            var offset = tableStart + i * 40;
            if (offset + 40 > span.Length)
                break;
            var name = Encoding.ASCII.GetString(span.Slice(offset, 8)).TrimEnd('\0');
            var characteristics = BinaryPrimitives.ReadUInt32LittleEndian(span.Slice(offset + 36, 4));
            if ((characteristics & SectionExecute) != 0 && (characteristics & SectionWrite) != 0)
                rwx = true;
            if (packer is null && PackerSectionNames.Contains(name))
                packer = name;
        }

        if (rwx)
            indicators.Add(new("pe_rwx_section", 0.35, "Section à la fois exécutable et inscriptible."));
        if (packer is not null)
            indicators.Add(new("pe_packer_section", 0.40, $"Section typique d'un packer : {packer}."));
    }

    /// <summary>Lit les noms d'entrées dans les en-têtes locaux déjà reçus, sans avoir le répertoire central (qui est en fin de fichier).</summary>
    private static List<string> ScanZipLocalHeaders(ReadOnlySpan<byte> span)
    {
        var names = new List<string>();
        long position = 0;
        while (names.Count < MaxZipEntries
            && position + 30 <= span.Length
            && BinaryPrimitives.ReadUInt32LittleEndian(span.Slice((int)position, 4)) == ZipLocalHeaderSignature)
        {
            var start = (int)position;
            var flags = BinaryPrimitives.ReadUInt16LittleEndian(span.Slice(start + 6, 2));
            var compressedSize = BinaryPrimitives.ReadUInt32LittleEndian(span.Slice(start + 18, 4));
            var nameLength = BinaryPrimitives.ReadUInt16LittleEndian(span.Slice(start + 26, 2));
            var extraLength = BinaryPrimitives.ReadUInt16LittleEndian(span.Slice(start + 28, 2));
            if (start + 30 + nameLength > span.Length)
                break;

            names.Add(Encoding.UTF8.GetString(span.Slice(start + 30, nameLength)));

            // Bit 3 : tailles écrites après les données, impossible de sauter jusqu'à l'entrée suivante.
            if ((flags & 0x0008) != 0)
                break;
            position = (long)start + 30 + nameLength + extraLength + compressedSize;
        }
        return names;
    }
}
