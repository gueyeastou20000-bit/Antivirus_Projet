namespace KeySecurity.Intelligence.Core.Models;

public enum AlertSeverity { Informational, Low, Medium, High, Critical }
public enum ConfidenceLevel { Low, Moderate, High }

public sealed record SecurityAlert(
    Guid AlertId,
    DateTimeOffset CreatedAt,
    string Title,
    string Description,
    AlertSeverity Severity,
    ConfidenceLevel Confidence,
    IReadOnlyList<ThreatEvidence> Evidence,
    IReadOnlyList<Guid> RelatedEventIds);
