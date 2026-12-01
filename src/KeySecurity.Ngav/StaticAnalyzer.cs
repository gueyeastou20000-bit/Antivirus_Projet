using System.Reflection.PortableExecutable;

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
        // Pas un exécutable Windows : rien à analyser ici
        if (data.Length < 2 || data[0] != (byte)'M' || data[1] != (byte)'Z')
            return [];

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
}