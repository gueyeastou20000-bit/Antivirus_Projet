using System.Globalization;
using KeySecurity.Contracts.Events;
using KeySecurity.Contracts.Sandbox;

namespace KeySecurity.Sandbox;

/// <summary>
/// Transforme un rapport ou une progression M3 en SecurityEvent publiable sur le bus.
/// Clés Metadata (contrat vers M2, M4, M5) : verdict, confidence, risk_score, mode, format, entropy, indicators, summary.
/// Clés ajoutées par le KDI progressif : phase (early_warning, final, abandoned), bytes_seen, kdi_trust, kdi_reasons, reason.
/// </summary>
public static class SandboxEventFactory
{
    public const string ModuleName = "sandbox";

    public static SecurityEvent Create(SandboxReport report, SandboxRequest request,
        IReadOnlyDictionary<string, string>? extraMetadata = null)
    {
        ArgumentNullException.ThrowIfNull(report);
        ArgumentNullException.ThrowIfNull(request);

        var metadata = new Dictionary<string, string>
        {
            ["verdict"] = report.Verdict.Kind.ToString(),
            ["confidence"] = Format(report.Verdict.Confidence),
            ["risk_score"] = Format(report.RiskScore),
            ["mode"] = report.Verdict.Mode.ToString(),
            ["format"] = report.FileFormat,
            ["entropy"] = Format(report.Entropy),
            ["indicators"] = string.Join(",", report.Indicators.Select(i => i.Name)),
            ["summary"] = report.Summary
        };
        if (extraMetadata is not null)
            foreach (var pair in extraMetadata)
                metadata[pair.Key] = pair.Value;

        return Build(report.Verdict.AnalyzedAt, MapSeverity(report), request.FilePath, report.Verdict.Sha256, metadata, request.CorrelationId);
    }

    /// <summary>
    /// Événement correspondant à une progression de téléchargement. Retourne null pour InProgress (pas publié, pour ne pas inonder le bus).
    /// </summary>
    public static SecurityEvent? CreateFromProgress(DownloadProgress progress, SandboxRequest request)
    {
        ArgumentNullException.ThrowIfNull(progress);
        ArgumentNullException.ThrowIfNull(request);
        var finalRequest = request with { FilePath = progress.Path };

        switch (progress.Phase)
        {
            case DownloadPhase.EarlyWarning:
            {
                var metadata = new Dictionary<string, string>
                {
                    ["phase"] = "early_warning",
                    ["verdict"] = nameof(SandboxVerdictKind.Suspicious),
                    ["confidence"] = Format(Math.Clamp(progress.PartialRisk, 0.5, 0.95)),
                    ["risk_score"] = Format(progress.PartialRisk),
                    ["mode"] = nameof(SandboxAnalysisMode.StaticOnly),
                    ["bytes_seen"] = progress.BytesSeen.ToString(CultureInfo.InvariantCulture),
                    ["indicators"] = string.Join(",", progress.PartialIndicators.Select(i => i.Name)),
                    ["summary"] = "Indices suspects détectés avant la fin du téléchargement."
                };
                var severity = progress.PartialRisk >= 0.8 ? SeverityLevel.High : SeverityLevel.Medium;
                return Build(DateTimeOffset.UtcNow, severity, progress.Path, null, metadata, request.CorrelationId);
            }
            case DownloadPhase.Completed when progress.FinalReport is not null:
            {
                var extra = new Dictionary<string, string>
                {
                    ["phase"] = "final",
                    ["bytes_seen"] = progress.BytesSeen.ToString(CultureInfo.InvariantCulture)
                };
                if (progress.FinalScore is not null)
                {
                    extra["kdi_trust"] = Format(progress.FinalScore.Trust);
                    extra["kdi_reasons"] = string.Join(",", progress.FinalScore.Reasons);
                }
                return Create(progress.FinalReport, finalRequest, extra);
            }
            case DownloadPhase.Abandoned:
            {
                var metadata = new Dictionary<string, string>
                {
                    ["phase"] = "abandoned",
                    ["verdict"] = nameof(SandboxVerdictKind.Unknown),
                    ["confidence"] = Format(0),
                    ["risk_score"] = Format(progress.PartialRisk),
                    ["mode"] = nameof(SandboxAnalysisMode.StaticOnly),
                    ["bytes_seen"] = progress.BytesSeen.ToString(CultureInfo.InvariantCulture),
                    ["indicators"] = string.Join(",", progress.PartialIndicators.Select(i => i.Name)),
                    ["reason"] = progress.Reason ?? "unknown",
                    ["summary"] = "Surveillance du téléchargement arrêtée sans verdict final."
                };
                return Build(DateTimeOffset.UtcNow, SeverityLevel.Low, progress.Path, null, metadata, request.CorrelationId);
            }
            default:
                return null;
        }
    }

    public static SeverityLevel MapSeverity(SandboxReport report) => report.Verdict.Kind switch
    {
        SandboxVerdictKind.Malicious => SeverityLevel.Critical,
        SandboxVerdictKind.Suspicious => report.RiskScore >= 0.7 ? SeverityLevel.High : SeverityLevel.Medium,
        SandboxVerdictKind.Unknown => SeverityLevel.Low,
        _ => SeverityLevel.Info
    };

    private static string Format(double value) => value.ToString("F2", CultureInfo.InvariantCulture);

    private static SecurityEvent Build(DateTimeOffset timestamp, SeverityLevel severity, string path, string? hash,
        IReadOnlyDictionary<string, string> metadata, string? correlationId) =>
        new()
        {
            Id = Guid.NewGuid(),
            Timestamp = timestamp,
            Category = EventCategory.Download,
            Type = EventType.Detected,
            Severity = severity,
            SourceModule = ModuleName,
            Host = Environment.MachineName,
            Actor = new Actor("KeySecurity.Sandbox", Environment.ProcessId, null, null),
            Target = new Target(path, hash, null, null),
            Metadata = metadata,
            CorrelationId = correlationId
        };
}
