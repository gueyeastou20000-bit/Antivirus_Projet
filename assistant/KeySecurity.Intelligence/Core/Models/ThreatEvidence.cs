namespace KeySecurity.Intelligence.Core.Models;

public sealed record ThreatEvidence(
    string EvidenceId,
    string Category,
    string Description,
    string SourceEventId,
    string? ObservedValue = null,
    string? ExpectedValue = null);
