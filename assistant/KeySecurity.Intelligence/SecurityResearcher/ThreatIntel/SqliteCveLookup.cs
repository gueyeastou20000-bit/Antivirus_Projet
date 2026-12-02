using System.Text.Json;
using KeySecurity.Intelligence.Core.Abstractions;
using KeySecurity.Intelligence.Core.Models;

namespace KeySecurity.Intelligence.SecurityResearcher.ThreatIntel;

/// <summary>
/// Service réel de recherche CVE adossé à la base SQLite locale CVE List V5.
/// Ne fabrique jamais de vulnérabilité et conserve la provenance CNA/ADP et les références.
/// </summary>
public sealed class SqliteCveLookup : ICveLookup
{
    private readonly ThreatIntelSqliteStore _store;

    public SqliteCveLookup(ThreatIntelSqliteStore store)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
    }

    public bool IsConfigured => CheckConfiguredSync();

    public string ProviderName => ResolveProviderNameSync();

    public async Task<CveLookupResult> LookupAsync(
        CveLookupQuery query,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(query);
        cancellationToken.ThrowIfCancellationRequested();

        if (string.IsNullOrWhiteSpace(query.SoftwareName))
            throw new ArgumentException("Le nom du logiciel ou identifiant CVE est requis.", nameof(query));

        var status = await _store.GetStatusAsync(cancellationToken);
        if (!status.Exists || status.CveRecordCount == 0)
        {
            return new CveLookupResult(
                IsAvailable: false,
                ProviderName: "SQLite CVE List V5 (uninitialized)",
                Matches: Array.Empty<CveAdvisoryReference>(),
                LimitationNote: "La base SQLite CVE List V5 locale est absente ou vide ; aucune vulnérabilité n'a été simulée.");
        }

        var sourceInfo = status.DataSources
            .FirstOrDefault(s => string.Equals(s.SourceKey, CveListV5Importer.SourceKey, StringComparison.OrdinalIgnoreCase));
        var providerBase = sourceInfo is not null && !string.IsNullOrWhiteSpace(sourceInfo.Version)
            ? $"{sourceInfo.Version} (SQLite)"
            : "CVE List V5 (SQLite)";

        var trimmedName = query.SoftwareName.Trim();
        if (trimmedName.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase))
        {
            var direct = await _store.GetCveByIdAsync(trimmedName, cancellationToken);
            if (direct is null)
            {
                return new CveLookupResult(
                    true,
                    providerBase,
                    Array.Empty<CveAdvisoryReference>(),
                    $"Aucune fiche trouvée pour '{trimmedName}' dans la base CVE locale.");
            }

            return new CveLookupResult(
                true,
                providerBase,
                [ToAdvisoryReference(direct, providerBase, trimmedName)]);
        }

        var candidates = await _store.FindCvesByProductAsync(
            trimmedName,
            query.Publisher,
            limit: 50,
            cancellationToken: cancellationToken);

        var matches = new List<CveAdvisoryReference>();
        var normQueryProduct = ThreatIntelSqliteStore.NormalizeToken(trimmedName);
        var normQueryVendor = string.IsNullOrWhiteSpace(query.Publisher)
            ? null
            : ThreatIntelSqliteStore.NormalizeToken(query.Publisher);

        foreach (var cve in candidates)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var relevantProducts = cve.AffectedProducts.Where(p =>
                MatchesProductName(p, normQueryProduct) &&
                (normQueryVendor is null || MatchesVendorName(p, normQueryVendor)))
                .ToArray();

            if (relevantProducts.Length == 0)
                continue;

            string? matchedSoftwareNote = null;
            if (!string.IsNullOrWhiteSpace(query.Version))
            {
                var versionEvaluation = EvaluateVersionAgainstProducts(query.Version.Trim(), relevantProducts);
                if (versionEvaluation == VersionMatchOutcome.Unaffected)
                    continue;

                var rep = relevantProducts[0];
                var baseLabel = FormatProductLabel(rep);
                matchedSoftwareNote = versionEvaluation == VersionMatchOutcome.Affected
                    ? $"{baseLabel} (version {query.Version.Trim()} affectée)"
                    : $"{baseLabel} (version {query.Version.Trim()} : plage à confirmer)";
            }
            else
            {
                matchedSoftwareNote = FormatProductLabel(relevantProducts[0]);
            }

            matches.Add(ToAdvisoryReference(cve, providerBase, matchedSoftwareNote));
        }

        var limitation = matches.Count == 0
            ? $"Aucune CVE correspondante trouvée dans CVE List V5 pour '{trimmedName}'" +
              (string.IsNullOrWhiteSpace(query.Version) ? "." : $" version '{query.Version}'.")
            : null;

        return new CveLookupResult(
            IsAvailable: true,
            ProviderName: providerBase,
            Matches: matches,
            LimitationNote: limitation);
    }

    public Task<CveRecordSummary?> GetCveByIdAsync(string cveId, CancellationToken cancellationToken = default) =>
        _store.GetCveByIdAsync(cveId, cancellationToken);

    public Task<IReadOnlyList<CveRecordSummary>> SearchCvesAsync(
        string query,
        bool includeRejected = false,
        int limit = 25,
        CancellationToken cancellationToken = default) =>
        _store.SearchCvesAsync(query, includeRejected, limit, cancellationToken);

    private static CveAdvisoryReference ToAdvisoryReference(
        CveRecordSummary cve,
        string providerBase,
        string? matchedSoftware)
    {
        var containers = cve.AffectedProducts
            .Select(p => p.ContainerSource)
            .Concat(cve.References.Select(r => r.ContainerSource))
            .Concat(cve.Weaknesses.Select(w => w.ContainerSource))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();

        var containerSuffix = containers.Length > 0 ? $" [{string.Join(", ", containers)}]" : string.Empty;
        var cweList = cve.Weaknesses
            .Where(w => !string.IsNullOrWhiteSpace(w.CweId))
            .Select(w => w.CweId!)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(3)
            .ToArray();
        var primaryUrl = cve.References.FirstOrDefault()?.Url;

        var summaryParts = new List<string>();
        if (!string.IsNullOrWhiteSpace(cve.PrimaryDescription))
            summaryParts.Add(cve.PrimaryDescription);
        else if (!string.IsNullOrWhiteSpace(cve.Title))
            summaryParts.Add(cve.Title);

        if (cweList.Length > 0)
            summaryParts.Add($"CWE: {string.Join(", ", cweList)}");
        if (!string.IsNullOrWhiteSpace(primaryUrl))
            summaryParts.Add($"Ref: {primaryUrl}");

        var severityLabel = !string.IsNullOrWhiteSpace(cve.HighestSeverity)
            ? (cve.HighestCvssScore.HasValue ? $"{cve.HighestSeverity} (CVSS {cve.HighestCvssScore.Value:0.0})" : cve.HighestSeverity)
            : null;

        return new CveAdvisoryReference(
            CveId: cve.CveId,
            Summary: string.Join(" | ", summaryParts),
            Severity: severityLabel,
            SourceProvider: $"{providerBase}{containerSuffix}",
            MatchedSoftware: matchedSoftware);
    }

    private static bool MatchesProductName(CveAffectedProductRecord product, string normalizedQuery)
    {
        return (!string.IsNullOrWhiteSpace(product.Product) &&
                product.Product.Trim().ToLowerInvariant().Contains(normalizedQuery, StringComparison.Ordinal)) ||
               (!string.IsNullOrWhiteSpace(product.PackageName) &&
                product.PackageName.Trim().ToLowerInvariant().Contains(normalizedQuery, StringComparison.Ordinal));
    }

    private static bool MatchesVendorName(CveAffectedProductRecord product, string normalizedVendor)
    {
        return !string.IsNullOrWhiteSpace(product.Vendor) &&
               product.Vendor.Trim().ToLowerInvariant().Contains(normalizedVendor, StringComparison.Ordinal);
    }

    private static string FormatProductLabel(CveAffectedProductRecord prod)
    {
        var name = prod.Product ?? prod.PackageName ?? "Unknown";
        return string.IsNullOrWhiteSpace(prod.Vendor) ? name : $"{prod.Vendor} {name}";
    }

    private enum VersionMatchOutcome
    {
        Affected,
        Unaffected,
        Inconclusive
    }

    private static VersionMatchOutcome EvaluateVersionAgainstProducts(
        string queryVersion,
        IReadOnlyList<CveAffectedProductRecord> products)
    {
        var sawInconclusive = false;

        foreach (var product in products)
        {
            if (string.IsNullOrWhiteSpace(product.VersionsJson))
            {
                if (string.Equals(product.DefaultStatus, "affected", StringComparison.OrdinalIgnoreCase))
                    sawInconclusive = true;
                continue;
            }

            try
            {
                using var doc = JsonDocument.Parse(product.VersionsJson);
                if (doc.RootElement.ValueKind != JsonValueKind.Array)
                    continue;

                var hasStructuredRange = false;
                foreach (var entry in doc.RootElement.EnumerateArray())
                {
                    if (entry.ValueKind != JsonValueKind.Object)
                        continue;

                    var status = entry.TryGetProperty("status", out var sProp) ? sProp.GetString() : null;
                    var version = entry.TryGetProperty("version", out var vProp) ? vProp.GetString() : null;
                    var lessThan = entry.TryGetProperty("lessThan", out var ltProp) ? ltProp.GetString() : null;
                    var lessThanOrEqual = entry.TryGetProperty("lessThanOrEqual", out var lteProp) ? lteProp.GetString() : null;

                    if (string.Equals(status, "unaffected", StringComparison.OrdinalIgnoreCase) &&
                        !string.IsNullOrWhiteSpace(version) &&
                        CompareVersionStrings(queryVersion, version) == 0)
                    {
                        return VersionMatchOutcome.Unaffected;
                    }

                    if (!string.Equals(status, "affected", StringComparison.OrdinalIgnoreCase))
                        continue;

                    hasStructuredRange = true;

                    if (version == "*")
                        return VersionMatchOutcome.Affected;

                    if (!string.IsNullOrWhiteSpace(lessThan))
                    {
                        var cmpLt = CompareVersionStrings(queryVersion, lessThan);
                        var cmpMin = string.IsNullOrWhiteSpace(version) || version == "0"
                            ? 1
                            : CompareVersionStrings(queryVersion, version);

                        if (cmpLt.HasValue && cmpMin.HasValue)
                        {
                            if (cmpLt.Value < 0 && cmpMin.Value >= 0)
                                return VersionMatchOutcome.Affected;
                            continue;
                        }

                        sawInconclusive = true;
                        continue;
                    }

                    if (!string.IsNullOrWhiteSpace(lessThanOrEqual))
                    {
                        var cmpLte = CompareVersionStrings(queryVersion, lessThanOrEqual);
                        var cmpMin = string.IsNullOrWhiteSpace(version) || version == "0"
                            ? 1
                            : CompareVersionStrings(queryVersion, version);

                        if (cmpLte.HasValue && cmpMin.HasValue)
                        {
                            if (cmpLte.Value <= 0 && cmpMin.Value >= 0)
                                return VersionMatchOutcome.Affected;
                            continue;
                        }

                        sawInconclusive = true;
                        continue;
                    }

                    if (!string.IsNullOrWhiteSpace(version))
                    {
                        var cmpExact = CompareVersionStrings(queryVersion, version);
                        if (cmpExact == 0)
                            return VersionMatchOutcome.Affected;
                        if (!cmpExact.HasValue)
                            sawInconclusive = true;
                    }
                }

                if (!hasStructuredRange &&
                    string.Equals(product.DefaultStatus, "affected", StringComparison.OrdinalIgnoreCase))
                {
                    sawInconclusive = true;
                }
            }
            catch (JsonException)
            {
                sawInconclusive = true;
            }
        }

        return sawInconclusive ? VersionMatchOutcome.Inconclusive : VersionMatchOutcome.Unaffected;
    }

    private static int? CompareVersionStrings(string left, string right)
    {
        if (string.Equals(left.Trim(), right.Trim(), StringComparison.OrdinalIgnoreCase))
            return 0;

        var leftParts = ParseNumericSegments(left);
        var rightParts = ParseNumericSegments(right);
        if (leftParts is null || rightParts is null)
            return null;

        var maxLen = Math.Max(leftParts.Count, rightParts.Count);
        for (var i = 0; i < maxLen; i++)
        {
            var l = i < leftParts.Count ? leftParts[i] : 0;
            var r = i < rightParts.Count ? rightParts[i] : 0;
            if (l != r)
                return l.CompareTo(r);
        }

        return 0;
    }

    private static List<long>? ParseNumericSegments(string version)
    {
        var cleaned = version.Trim();
        if (cleaned.StartsWith('v') || cleaned.StartsWith('V'))
            cleaned = cleaned[1..];

        var plusIdx = cleaned.IndexOf('+');
        if (plusIdx >= 0)
            cleaned = cleaned[..plusIdx];

        var dashIdx = cleaned.IndexOf('-');
        if (dashIdx >= 0)
            cleaned = cleaned[..dashIdx];

        var rawParts = cleaned.Split('.', StringSplitOptions.RemoveEmptyEntries);
        if (rawParts.Length == 0)
            return null;

        var numbers = new List<long>(rawParts.Length);
        foreach (var part in rawParts)
        {
            if (!long.TryParse(part, out var num))
                return null;
            numbers.Add(num);
        }

        return numbers;
    }

    private bool CheckConfiguredSync()
    {
        try
        {
            var status = _store.GetStatusAsync().GetAwaiter().GetResult();
            return status.Exists && status.CveRecordCount > 0;
        }
        catch
        {
            return false;
        }
    }

    private string ResolveProviderNameSync()
    {
        try
        {
            var source = _store.GetDataSourceAsync(CveListV5Importer.SourceKey).GetAwaiter().GetResult();
            return source is not null && !string.IsNullOrWhiteSpace(source.Version)
                ? $"{source.Version} (SQLite)"
                : "SQLite CVE List V5";
        }
        catch
        {
            return "SQLite CVE List V5";
        }
    }
}
