using System.Security;
using System.IO;
using Microsoft.Win32;
using KeySecurity.Intelligence.Core.Models;
using KeySecurity.Intelligence.SecurityResearcher.ThreatIntel;

namespace KeySecurityAI.Services;

public sealed record InstalledSoftwareItem(
    string Name,
    string Version,
    string Publisher,
    string InstallLocation,
    IReadOnlyList<CveAdvisoryReference> Vulnerabilities);

public sealed record SoftwareInventoryScanResult(
    DateTimeOffset ScannedAt,
    IReadOnlyList<InstalledSoftwareItem> Software,
    bool DatabaseAvailable,
    string ProviderName,
    string? LimitationNote);

/// <summary>Inventaire Windows en lecture seule + recherche CVE dans la base locale.</summary>
public sealed class SoftwareInventoryService
{
    private const int MaxSoftwareToCheck = 150;
    private readonly string _databasePath;

    public SoftwareInventoryService(string? databasePath = null)
    {
        _databasePath = ResolveDatabasePath(databasePath);
    }

    private static string ResolveDatabasePath(string? configuredPath)
    {
        if (!string.IsNullOrWhiteSpace(configuredPath))
            return Path.GetFullPath(configuredPath);

        var relative = ThreatIntelProviderFactory.DefaultRelativeDatabasePath;
        var candidates = new[]
        {
            Path.Combine(Environment.CurrentDirectory, relative),
            Path.Combine(AppContext.BaseDirectory, relative),
            Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", relative))
        };
        return candidates.FirstOrDefault(File.Exists) ?? Path.GetFullPath(relative);
    }

    public async Task<SoftwareInventoryScanResult> ScanDemoAsync(CancellationToken ct = default)
    {
        var lookup = ThreatIntelProviderFactory.CreateCveLookup(_databasePath);
        var result = await lookup.LookupAsync(new CveLookupQuery("CVE-2021-44228"), ct);
        var item = new InstalledSoftwareItem("Fixture de démonstration Log4j", "2.14.1", "Apache", "", result.Matches);
        return new SoftwareInventoryScanResult(DateTimeOffset.UtcNow, [item], lookup.IsConfigured, lookup.ProviderName, lookup.IsConfigured ? "Données de démonstration : aucun logiciel n’a été installé ni modifié." : "Base CVE locale absente.");
    }

    public async Task<SoftwareInventoryScanResult> ScanAsync(CancellationToken ct = default)
    {
        var installed = ReadInstalledSoftware()
            .GroupBy(x => $"{x.Name.ToUpperInvariant()}|{x.Version}|{x.Publisher.ToUpperInvariant()}")
            .Select(g => g.First())
            .OrderBy(x => x.Name)
            .Take(MaxSoftwareToCheck)
            .ToArray();

        var lookup = ThreatIntelProviderFactory.CreateCveLookup(_databasePath);
        var results = new InstalledSoftwareItem[installed.Length];
        var options = new ParallelOptions { MaxDegreeOfParallelism = 2, CancellationToken = ct };

        await Parallel.ForEachAsync(Enumerable.Range(0, installed.Length), options, async (index, token) =>
        {
            var item = installed[index];
            var result = await lookup.LookupAsync(
                new CveLookupQuery(item.Name, item.Version, item.Publisher), token);
            results[index] = new InstalledSoftwareItem(
                item.Name,
                item.Version,
                item.Publisher,
                item.InstallLocation,
                result.Matches);
        });

        return new SoftwareInventoryScanResult(
            DateTimeOffset.UtcNow,
            results.Where(x => x is not null).OrderBy(x => x.Name).ToArray(),
            lookup.IsConfigured,
            lookup.ProviderName,
            lookup.IsConfigured ? null : "La base CVE locale est absente ou vide.");
    }

    private static IReadOnlyList<RawInstalledSoftware> ReadInstalledSoftware()
    {
        var result = new List<RawInstalledSoftware>();
        var uninstallPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            ReadHive(RegistryHive.LocalMachine, view, uninstallPath, result);
            ReadHive(RegistryHive.CurrentUser, view, uninstallPath, result);
        }

        return result;
    }

    private static void ReadHive(
        RegistryHive hive,
        RegistryView view,
        string uninstallPath,
        ICollection<RawInstalledSoftware> destination)
    {
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(hive, view);
            using var uninstall = baseKey.OpenSubKey(uninstallPath);
            if (uninstall is null) return;

            foreach (var subKeyName in uninstall.GetSubKeyNames())
            {
                using var key = uninstall.OpenSubKey(subKeyName);
                if (key is null) continue;

                var name = key.GetValue("DisplayName") as string;
                if (string.IsNullOrWhiteSpace(name)) continue;

                var version = (key.GetValue("DisplayVersion") as string)?.Trim() ?? "";
                var publisher = (key.GetValue("Publisher") as string)?.Trim() ?? "";
                var location = (key.GetValue("InstallLocation") as string)?.Trim() ?? "";
                destination.Add(new RawInstalledSoftware(name.Trim(), version, publisher, location));
            }
        }
        catch (SecurityException) { }
        catch (UnauthorizedAccessException) { }
    }

    private sealed record RawInstalledSoftware(string Name, string Version, string Publisher, string InstallLocation);
}
