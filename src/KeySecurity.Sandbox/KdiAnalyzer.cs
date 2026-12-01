using KeySecurity.Contracts.Sandbox;

namespace KeySecurity.Sandbox;

/// <summary>
/// KDI (KEYSECURITY Download Intelligence) : score de confiance d'un téléchargement,
/// à partir du rapport sandbox et de la source. Pour l'analyse pendant le téléchargement, voir ProgressiveDownloadAnalyzer.
/// </summary>
public sealed class KdiAnalyzer : IDownloadAnalyzer
{
    private readonly ISandboxAnalyzer _sandbox;

    public KdiAnalyzer(ISandboxAnalyzer sandbox)
    {
        _sandbox = sandbox ?? throw new ArgumentNullException(nameof(sandbox));
    }

    public async Task<KdiScore> ScoreAsync(SandboxRequest request, CancellationToken ct = default)
    {
        var report = await _sandbox.AnalyzeAsync(request, ct);
        return Score(report, request.SourceUrl);
    }

    /// <summary>Calcule le score KDI d'un rapport déjà produit, sans relancer d'analyse.</summary>
    public static KdiScore Score(SandboxReport report, string? sourceUrl)
    {
        ArgumentNullException.ThrowIfNull(report);
        var reasons = report.Indicators.Where(i => i.Weight > 0).Select(i => i.Name).ToList();

        var trust = report.Verdict.Kind == SandboxVerdictKind.Unknown ? 0.5 : 1.0 - report.RiskScore;
        if (report.Verdict.Kind == SandboxVerdictKind.Unknown)
            reasons.Add("analysis_incomplete");

        var (penalty, sourceReasons) = ScoreSource(sourceUrl);
        trust -= penalty;
        reasons.AddRange(sourceReasons);

        if (reasons.Count == 0)
            reasons.Add("no_indicator");

        return new KdiScore(report.Verdict.Sha256, Math.Round(Math.Clamp(trust, 0, 1), 2), reasons);
    }

    internal static (double Penalty, IReadOnlyList<string> Reasons) ScoreSource(string? sourceUrl)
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
        return (penalty, reasons);
    }
}
