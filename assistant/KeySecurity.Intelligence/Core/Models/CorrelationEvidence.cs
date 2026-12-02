namespace KeySecurity.Intelligence.Core.Models;

public enum CorrelationType
{
    SameHost,
    SameProcess,
    SameFilePath,
    SameFileHash,
    TemporalProximity,
    ParentChildProcess,
    SharedNetworkIndicator,
    BehavioralSequence,
    Contextual
}

public enum CorrelationStrength
{
    Weak,
    Moderate,
    Strong
}

public sealed record CorrelationEvidence(
    string EvidenceId,
    CorrelationType Type,
    string Description,
    IReadOnlyList<Guid> RelatedEventIds,
    CorrelationStrength Strength);