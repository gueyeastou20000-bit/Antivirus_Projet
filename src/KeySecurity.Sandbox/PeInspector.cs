using System.Reflection.PortableExecutable;
using KeySecurity.Contracts.Sandbox;

namespace KeySecurity.Sandbox;

/// <summary>Inspection statique d'un exécutable Windows (PE) sans l'exécuter.</summary>
public static class PeInspector
{
    private const int MinSectionBytesForEntropy = 4096;
    private const int MaxSectionBytesRead = 8 * 1024 * 1024;

    private static readonly HashSet<string> PackerSectionNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "UPX0", "UPX1", "UPX2", ".aspack", ".adata", ".themida", ".vmp0", ".vmp1", ".petite", ".mpress1", ".mpress2"
    };

    public static IReadOnlyList<SandboxIndicator> Inspect(string path)
    {
        var indicators = new List<SandboxIndicator>();
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var peReader = new PEReader(stream);
            var headers = peReader.PEHeaders;
            var peHeader = headers.PEHeader;
            if (peHeader is null)
            {
                indicators.Add(new("pe_malformed", 0.30, "En-tête PE optionnel absent."));
                return indicators;
            }

            var managed = headers.CorHeader is not null;
            using var raw = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);

            var rwx = false;
            string? packerName = null;
            string? packedSection = null;
            var entryPointInSection = peHeader.AddressOfEntryPoint == 0;

            foreach (var section in headers.SectionHeaders)
            {
                var flags = section.SectionCharacteristics;
                if (flags.HasFlag(SectionCharacteristics.MemExecute) && flags.HasFlag(SectionCharacteristics.MemWrite))
                    rwx = true;
                if (PackerSectionNames.Contains(section.Name))
                    packerName ??= section.Name;

                var start = section.VirtualAddress;
                var size = Math.Max(section.VirtualSize, section.SizeOfRawData);
                if (peHeader.AddressOfEntryPoint >= start && peHeader.AddressOfEntryPoint < start + size)
                    entryPointInSection = true;

                if (section.SizeOfRawData >= MinSectionBytesForEntropy
                    && section.PointerToRawData < raw.Length
                    && packedSection is null)
                {
                    var length = (int)Math.Min(Math.Min(section.SizeOfRawData, MaxSectionBytesRead), raw.Length - section.PointerToRawData);
                    var buffer = new byte[length];
                    raw.Position = section.PointerToRawData;
                    raw.ReadExactly(buffer);
                    if (EntropyCounter.Compute(buffer) > 7.2)
                        packedSection = section.Name;
                }
            }

            if (rwx)
                indicators.Add(new("pe_rwx_section", 0.35, "Section à la fois exécutable et inscriptible."));
            if (packerName is not null)
                indicators.Add(new("pe_packer_section", 0.40, $"Section typique d'un packer : {packerName}."));
            if (packedSection is not null)
                indicators.Add(new("pe_high_entropy_section", 0.30, $"Section à très forte entropie (compressée ou chiffrée) : {packedSection}."));
            if (!entryPointInSection)
                indicators.Add(new("pe_entrypoint_outside_section", 0.40, "Le point d'entrée ne se trouve dans aucune section."));
            if (!managed && peHeader.ImportTableDirectory.Size == 0)
                indicators.Add(new("pe_no_imports", 0.25, "Aucun import déclaré (résolution d'API probablement dynamique)."));
            if (peHeader.CertificateTableDirectory.Size > 0)
                indicators.Add(new("pe_signature_block_present", 0.0, "Bloc de signature présent. Sa validité est vérifiée séparément."));

            indicators.AddRange(InspectImports(peReader));
        }
        catch (Exception ex) when (ex is BadImageFormatException or InvalidOperationException or EndOfStreamException or ArgumentException)
        {
            indicators.Add(new("pe_malformed", 0.30, "Fichier annoncé comme PE mais structure invalide."));
        }
        return indicators;
    }

    /// <summary>Une table d'imports illisible n'est pas un indice en soi : on l'ignore plutôt que de condamner le fichier.</summary>
    private static IReadOnlyList<SandboxIndicator> InspectImports(PEReader peReader)
    {
        try
        {
            return ImportRules.Evaluate(PeImportAnalyzer.ReadImportedFunctions(peReader));
        }
        catch (Exception ex) when (ex is BadImageFormatException or InvalidOperationException or ArgumentException)
        {
            return Array.Empty<SandboxIndicator>();
        }
    }
}
