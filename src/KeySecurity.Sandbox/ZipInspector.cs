using System.IO.Compression;
using KeySecurity.Contracts.Sandbox;

namespace KeySecurity.Sandbox;

/// <summary>Inspection d'une archive ZIP sans rien extraire sur le disque.</summary>
public static class ZipInspector
{
    private const int MaxEntriesInspected = 100_000;
    private const int MaxEntriesBeforeBombSuspicion = 20_000;
    private const long BombTotalBytes = 1L * 1024 * 1024 * 1024;
    private const long BombRatioMinBytes = 100L * 1024 * 1024;
    private const double BombRatio = 100;

    public static IReadOnlyList<SandboxIndicator> Inspect(string path)
    {
        var indicators = new List<SandboxIndicator>();
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var zip = new ZipArchive(stream, ZipArchiveMode.Read);

            long totalUncompressed = 0;
            long totalCompressed = 0;
            var count = 0;
            string? traversal = null;
            string? executable = null;
            string? doubleExtension = null;

            foreach (var entry in zip.Entries)
            {
                if (++count > MaxEntriesInspected)
                    break;
                totalUncompressed += entry.Length;
                totalCompressed += entry.CompressedLength;

                var name = entry.FullName.Replace('\\', '/');
                if (name.EndsWith('/'))
                    continue;

                if (traversal is null && (name.StartsWith('/') || name.Split('/').Contains("..")
                    || (name.Length > 1 && name[1] == ':')))
                    traversal = entry.FullName;
                if (executable is null && ExtensionRules.IsExecutableName(name))
                    executable = entry.FullName;
                if (doubleExtension is null && ExtensionRules.HasDoubleExtension(Path.GetFileName(name)))
                    doubleExtension = entry.FullName;
            }

            if (traversal is not null)
                indicators.Add(new("archive_path_traversal", 0.60, $"Entrée avec chemin dangereux (zip-slip) : {traversal}."));
            if (executable is not null)
                indicators.Add(new("archive_contains_executable", 0.30, $"L'archive contient un exécutable ou un script : {executable}."));
            if (doubleExtension is not null)
                indicators.Add(new("archive_double_extension", 0.40, $"Entrée à double extension : {doubleExtension}."));

            var ratio = totalCompressed > 0 ? (double)totalUncompressed / totalCompressed : 0;
            if (count > MaxEntriesBeforeBombSuspicion
                || totalUncompressed > BombTotalBytes
                || (totalUncompressed > BombRatioMinBytes && ratio > BombRatio))
                indicators.Add(new("archive_bomb_suspected", 0.60, "Taille décompressée ou nombre d'entrées anormalement élevé."));
        }
        catch (Exception ex) when (ex is InvalidDataException or EndOfStreamException or ArgumentException)
        {
            indicators.Add(new("archive_corrupt", 0.30, "Archive ZIP illisible ou corrompue."));
        }
        return indicators;
    }
}
