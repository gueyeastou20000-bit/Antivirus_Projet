using KeySecurity.Contracts.Events;
using KeySecurity.Contracts.Sandbox;

namespace KeySecurity.Sandbox;

/// <summary>
/// Transforme un rapport M3 en SecurityEvent publiable sur le bus.
/// Clés Metadata (contrat vers M2, M4, M5) : verdict, confidence, risk_score, mode, format, entropy, indicators, summary.
/// </summary>
public static class SandboxEventFactory
{
    public const string ModuleName = "sandbox";

    public static SecurityEvent Create(SandboxReport report, SandboxRequest request)
    {
        ArgumentNullException.ThrowIfNull(report);
        ArgumentNullException.ThrowIfNull(request);

        var metadata = new Dictionary<string, string>
        {
            ["verdict"] = report.Verdict.Kind.ToString(),
            ["confidence"] = report.Verdict.Confidence.ToString("F2", System.Globalization.CultureInfo.InvariantCulture),
            ["risk_score"] = report.RiskScore.ToString("F2", System.Globalization.CultureInfo.InvariantCulture),
            ["mode"] = report.Verdict.Mode.ToString(),
            ["format"] = report.FileFormat,
            ["entropy"] = report.Entropy.ToString("F2", System.Globalization.CultureInfo.InvariantCulture),
            ["indicators"] = string.Join(",", report.Indicators.Select(i => i.Name)),
            ["summary"] = report.Summary
        };

        return new SecurityEvent
        {
            Id = Guid.NewGuid(),
            Timestamp = report.Verdict.AnalyzedAt,
            Category = EventCategory.Download,
            Type = EventType.Detected,
            Severity = MapSeverity(report),
            SourceModule = ModuleName,
            Host = Environment.MachineName,
            Actor = new Actor("KeySecurity.Sandbox", Environment.ProcessId, null, null),
            Target = new Target(request.FilePath, report.Verdict.Sha256, null, null),
            Metadata = metadata,
            CorrelationId = request.CorrelationId
        };
    }

    public static SeverityLevel MapSeverity(SandboxReport report) => report.Verdict.Kind switch
    {
        SandboxVerdictKind.Malicious => SeverityLevel.Critical,
        SandboxVerdictKind.Suspicious => report.RiskScore >= 0.7 ? SeverityLevel.High : SeverityLevel.Medium,
        SandboxVerdictKind.Unknown => SeverityLevel.Low,
        _ => SeverityLevel.Info
    };
}
