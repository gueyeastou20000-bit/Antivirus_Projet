using System.IO.Compression;
using KeySecurity.Contracts.Sandbox;

namespace KeySecurity.Sandbox;

/// <summary>Inspection d'une archive ZIP complète sans rien extraire sur le disque.</summary>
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
            var names = new List<string>();

            foreach (var entry in zip.Entries)
            {
                if (++count > MaxEntriesInspected)
                    break;
                totalUncompressed += entry.Length;
                totalCompressed += entry.CompressedLength;
                names.Add(entry.FullName);
            }

            indicators.AddRange(ZipNameRules.Inspect(names));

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
