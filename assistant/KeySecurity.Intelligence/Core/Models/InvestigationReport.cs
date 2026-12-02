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
    IReadOnlyList<ThreatEvidence> Evidence)
{
    public IncidentTimeline? Timeline { get; init; }
    public IReadOnlyList<ObservedFact> ObservedFacts { get; init; } = Array.Empty<ObservedFact>();
    public IReadOnlyList<AnalyticalHypothesis> Hypotheses { get; init; } = Array.Empty<AnalyticalHypothesis>();
    public IReadOnlyList<string> ConcordantIndicators { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> ContradictoryIndicators { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> CorrelationRulesApplied { get; init; } = Array.Empty<string>();
    public IReadOnlyList<AttackMappingReference> AttackMappings { get; init; } = Array.Empty<AttackMappingReference>();
    public IReadOnlyList<CveAdvisoryReference> CveReferences { get; init; } = Array.Empty<CveAdvisoryReference>();
    public IReadOnlyList<string> Limitations { get; init; } = Array.Empty<string>();
}
