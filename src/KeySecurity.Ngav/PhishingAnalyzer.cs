using System.Net;

namespace KeySecurity.Ngav;

public sealed record UrlReputationResult(bool IsMalicious, string Provider, string? Details = null);

/// <summary>Adaptateur de réputation interchangeable (service local, cache ou API d'équipe).</summary>
public interface IUrlReputationProvider
{
    ValueTask<UrlReputationResult?> CheckAsync(Uri uri, CancellationToken cancellationToken = default);
}

public sealed record AttachmentScanResult(string FileName, ScanResult Scan);

/// <summary>Heuristiques locales d'hameçonnage. Les URLs ne sont jamais ouvertes par cet analyseur.</summary>
public sealed class PhishingAnalyzer
{
    private static readonly HashSet<string> ShortenerHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "bit.ly", "tinyurl.com", "t.co", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly"
    };

    private static readonly string[] SuspiciousPathTerms =
        ["login", "signin", "verify", "account", "password", "wallet", "secure"];

    private static readonly string[] ExecutableAttachmentExtensions =
        [".exe", ".scr", ".com", ".bat", ".cmd", ".ps1", ".js", ".jse", ".vbs", ".hta", ".msi",
         ".iso", ".img", ".zip", ".rar", ".7z", ".docm", ".xlsm", ".pptm"];

    private readonly HashSet<string> _knownBadHosts;
    private readonly IUrlReputationProvider? _reputationProvider;

    public PhishingAnalyzer(
        IEnumerable<string>? knownBadHosts = null,
        IUrlReputationProvider? reputationProvider = null)
    {
        _knownBadHosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var host in knownBadHosts ?? [])
        {
            var normalized = NormalizeHost(host);
            if (normalized.Length > 0)
                _knownBadHosts.Add(normalized);
        }
        _reputationProvider = reputationProvider;
    }

    public IReadOnlyList<DetectionSignal> AnalyzeUrl(string? rawUrl)
    {
        if (string.IsNullOrWhiteSpace(rawUrl) || !Uri.TryCreate(rawUrl.Trim(), UriKind.Absolute, out var uri))
            return [new DetectionSignal("phishing_invalid_url", 0.15, "phishing")];

        var signals = new List<DetectionSignal>();
        var scheme = uri.Scheme;
        if (!scheme.Equals(Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) &&
            !scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            return [new DetectionSignal("phishing_unsupported_url_scheme", 0.3, "phishing", scheme)];

        var host = NormalizeHost(uri.IdnHost);
        if (_knownBadHosts.Any(badHost => IsSameOrSubdomain(host, badHost)))
            signals.Add(new DetectionSignal("phishing_known_bad_domain", 0.95, "phishing", host));
        if (uri.UserInfo.Length > 0)
            signals.Add(new DetectionSignal("phishing_url_contains_credentials", 0.45, "phishing", host));
        if (IPAddress.TryParse(host.Trim('[', ']'), out _))
            signals.Add(new DetectionSignal("phishing_ip_literal_host", 0.35, "phishing", host));
        if (host.Split('.').Any(label => label.StartsWith("xn--", StringComparison.OrdinalIgnoreCase)))
            signals.Add(new DetectionSignal("phishing_punycode_host", 0.35, "phishing", host));
        if (ShortenerHosts.Contains(host))
            signals.Add(new DetectionSignal("phishing_url_shortener", 0.2, "phishing", host));
        if (host.Length > 55 || host.Count(character => character == '.') >= 5)
            signals.Add(new DetectionSignal("phishing_unusual_host_shape", 0.2, "phishing", host));
        if (scheme.Equals(Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase))
            signals.Add(new DetectionSignal("phishing_unencrypted_http", 0.1, "phishing", host));

        var pathAndQuery = uri.PathAndQuery;
        if (pathAndQuery.Length > 180)
            signals.Add(new DetectionSignal("phishing_long_url", 0.15, "phishing"));
        if (SuspiciousPathTerms.Any(term => pathAndQuery.Contains(term, StringComparison.OrdinalIgnoreCase)) &&
            (pathAndQuery.Contains("%40", StringComparison.OrdinalIgnoreCase) || host.Contains('-') || uri.Query.Length > 80))
            signals.Add(new DetectionSignal("phishing_credential_landing_pattern", 0.25, "phishing", host));

        return signals;
    }

    public async ValueTask<IReadOnlyList<DetectionSignal>> AnalyzeUrlAsync(
        string? rawUrl,
        CancellationToken cancellationToken = default)
    {
        var signals = AnalyzeUrl(rawUrl).ToList();
        if (_reputationProvider is null || !Uri.TryCreate(rawUrl?.Trim(), UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
            return signals;

        var reputation = await _reputationProvider.CheckAsync(uri, cancellationToken).ConfigureAwait(false);
        if (reputation is not null)
        {
            signals.Add(new DetectionSignal(
                reputation.IsMalicious ? "phishing_reputation_malicious" : "phishing_reputation_checked",
                reputation.IsMalicious ? 1.0 : 0.0,
                "phishing",
                $"{reputation.Provider};{reputation.Details ?? string.Empty}"));
        }
        return signals;
    }

    /// <summary>Inspecte une pièce jointe en mémoire sans la lancer.</summary>
    public AttachmentScanResult AnalyzeAttachment(byte[] content, string fileName, FileScanner? scanner = null)
    {
        ArgumentNullException.ThrowIfNull(content);
        ArgumentException.ThrowIfNullOrWhiteSpace(fileName);
        using var ownedScanner = scanner is null ? new FileScanner() : null;
        var scan = (scanner ?? ownedScanner!).ScanBytes(content, fileName);
        var extension = Path.GetExtension(fileName);
        if (ExecutableAttachmentExtensions.Contains(extension, StringComparer.OrdinalIgnoreCase))
        {
            scan = scan with
            {
                Signals = scan.Signals.Append(new DetectionSignal(
                    "phishing_high_risk_attachment_type", 0.2, "phishing", extension)).ToArray()
            };
        }
        return new AttachmentScanResult(fileName, scan);
    }

    private static string NormalizeHost(string host) => host.Trim().TrimEnd('.').Trim('[', ']').ToLowerInvariant();

    private static bool IsSameOrSubdomain(string host, string knownBadHost) =>
        host.Equals(knownBadHost, StringComparison.OrdinalIgnoreCase) ||
        host.EndsWith('.' + knownBadHost, StringComparison.OrdinalIgnoreCase);
}
