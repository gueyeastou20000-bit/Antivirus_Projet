namespace KeySecurity.Intelligence.Core.Models;

/// <summary>
/// Explication structurée et traçable d'une conclusion ou proposition produite par le moteur déterministe M4.
/// </summary>
public sealed record DecisionExplanation(
    Guid SubjectId,
    string SubjectType,
    DateTimeOffset GeneratedAt,
    string EngineNature,
    IReadOnlyList<Guid> SourceEventIds,
    IReadOnlyList<ThreatEvidence> Evidence,
    IReadOnlyList<string> CorrelationRulesUsed,
    IReadOnlyList<string> ObservedFacts,
    IReadOnlyList<string> Hypotheses,
    IReadOnlyList<string> DeterministicReasoningSteps,
    ConfidenceLevel Confidence,
    IReadOnlyList<string> Uncertainties,
    IReadOnlyList<string> Recommendations,
    M1PolicyDecision? M1Decision,
    string NarrativeSummary);
