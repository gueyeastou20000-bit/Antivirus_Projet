namespace KeySecurity.Intelligence.Core.Models;

public sealed record InvestigationReport(
    Guid ReportId,
    DateTimeOffset GeneratedAt,
    Guid IncidentId,
    string ExecutiveSummary,
    string Assessment,
    ConfidenceLevel Confidence,
    IReadOnlyList<string> Findings,
    IReadOnlyList<string> Uncertainties,
    IReadOnlyList<string> RecommendedNextSteps,
    IReadOnlyList<ThreatEvidence> Evidence);
