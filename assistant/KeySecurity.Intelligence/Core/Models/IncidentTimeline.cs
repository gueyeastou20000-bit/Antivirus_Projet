namespace KeySecurity.Intelligence.Core.Models;

/// <summary>
/// Entrée chronologique issue d'un événement observé lors de la reconstruction d'un incident.
/// </summary>
public sealed record TimelineEntry(
    int Order,
    DateTimeOffset Timestamp,
    Guid EventId,
    string HostId,
    EventSource Source,
    string EventType,
    string Summary,
    int? ProcessId,
    string? ProcessName,
    string? FilePath,
    string? Sha256,
    IReadOnlyList<Guid> CorrelationGroupIds,
    IReadOnlyList<string> RelatedEvidenceIds,
    bool IsDirectlyLinkedToIncident = true,
    DateTimeOffset? ProcessStartTime = null);

/// <summary>
/// Chronologie déterministe reconstruite à partir d'un incident et de ses événements associés.
/// </summary>
public sealed record IncidentTimeline(
    Guid IncidentId,
    DateTimeOffset ReconstructedAt,
    DateTimeOffset? StartTime,
    DateTimeOffset? EndTime,
    IReadOnlyList<TimelineEntry> Entries,
    IReadOnlyList<CorrelatedEventGroup> CorrelationGroups,
    IReadOnlyList<Guid> MissingIncidentEventIds,
    IReadOnlyList<string> GapsAndUncertainties);
