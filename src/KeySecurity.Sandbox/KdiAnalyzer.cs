using KeySecurity.Contracts.Sandbox;

namespace KeySecurity.Sandbox;

/// <summary>
/// KDI (KEYSECURITY Download Intelligence) : score de confiance d'un téléchargement,
/// à partir du rapport sandbox et de la source. Pour l'analyse pendant le téléchargement, voir ProgressiveDownloadAnalyzer.
/// Si la demande ne donne pas la source, elle est lue dans la marque Mark-of-the-Web du fichier (Windows).
/// </summary>
public sealed class KdiAnalyzer : IDownloadAnalyzer
{
    private const double ValidSignatureBonus = 0.10;

    private static readonly HashSet<string> UrlShorteners = new(StringComparer.OrdinalIgnoreCase)
    {
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly", "rebrand.ly", "shorturl.at", "tiny.cc"
    };

    private readonly ISandboxAnalyzer _sandbox;

    public KdiAnalyzer(ISandboxAnalyzer sandbox)
    {
        _sandbox = sandbox ?? throw new ArgumentNullException(nameof(sandbox));
    }

    public async Task<KdiScore> ScoreAsync(SandboxRequest request, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var report = await _sandbox.AnalyzeAsync(request, ct);
        var sourceUrl = request.SourceUrl ?? MarkOfTheWeb.SourceUrl(MarkOfTheWeb.TryRead(request.FilePath));
        return Score(report, sourceUrl);
    }

    /// <summary>Calcule le score KDI d'un rapport déjà produit, sans relancer d'analyse.</summary>
    public static KdiScore Score(SandboxReport report, string? sourceUrl)
    {
        ArgumentNullException.ThrowIfNull(report);
        var reasons = report.Indicators.Where(i => i.Weight > 0).Select(i => i.Name).ToList();

        var trust = report.Verdict.Kind == SandboxVerdictKind.Unknown ? 0.5 : 1.0 - report.RiskScore;
        if (report.Verdict.Kind == SandboxVerdictKind.Unknown)
            reasons.Add("analysis_incomplete");

        // Une signature valide rassure un peu, sans jamais autoriser quoi que ce soit : un score n'est pas une permission.
        if (report.Indicators.Any(i => i.Name == "signature_valid"))
        {
            trust += ValidSignatureBonus;
            reasons.Add("signature_valid");
        }

        var (penalty, sourceReasons) = ScoreSource(sourceUrl);
        trust -= penalty;
        reasons.AddRange(sourceReasons);

        if (reasons.Count == 0)
            reasons.Add("no_indicator");

        return new KdiScore(report.Verdict.Sha256, Math.Round(Math.Clamp(trust, 0, 1), 2), reasons);
    }

    /// <summary>Pénalité de confiance et raisons liées à l'adresse d'origine d'un téléchargement.</summary>
    public static (double Penalty, IReadOnlyList<string> Reasons) ScoreSource(string? sourceUrl)
    {
        var reasons = new List<string>();
        if (string.IsNullOrWhiteSpace(sourceUrl))
            return (0, reasons);
        if (!Uri.TryCreate(sourceUrl, UriKind.Absolute, out var uri))
        {
            reasons.Add("source_url_invalid");
            return (0.10, reasons);
        }

        var penalty = 0.0;
        if (uri.Scheme == Uri.UriSchemeHttp)
        {
            penalty += 0.10;
            reasons.Add("source_non_https");
        }
        if (uri.HostNameType is UriHostNameType.IPv4 or UriHostNameType.IPv6)
        {
            penalty += 0.15;
            reasons.Add("source_ip_literal");
        }
        else if (UrlShorteners.Contains(uri.Host))
        {
            penalty += 0.10;
            reasons.Add("source_url_shortener");
        }
        if (uri.IdnHost.Contains("xn--", StringComparison.OrdinalIgnoreCase))
        {
            penalty += 0.15;
            reasons.Add("source_punycode");
        }
        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            penalty += 0.15;
            reasons.Add("source_userinfo_in_url");
        }
        if (!uri.IsDefaultPort)
        {
            penalty += 0.05;
            reasons.Add("source_nonstandard_port");
        }
        return (penalty, reasons);
    }
}
