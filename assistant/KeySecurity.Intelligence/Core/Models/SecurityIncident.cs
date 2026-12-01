namespace KeySecurity.Intelligence.Core.Models;

public enum IncidentStatus { Open, Investigating, Contained, Resolved, FalsePositive }

public sealed record SecurityIncident(
    Guid IncidentId,
    DateTimeOffset FirstSeen,
    DateTimeOffset LastSeen,
    string Title,
    string Summary,
    IncidentStatus Status,
    AlertSeverity Severity,
    IReadOnlyList<Guid> EventIds,
    IReadOnlyList<Guid> AlertIds);
