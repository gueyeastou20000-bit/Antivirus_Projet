namespace KeySecurity.Intelligence.Core.Models;

public sealed record CorrelatedEventGroup(
    Guid GroupId,
    IReadOnlyList<Guid> EventIds,
    IReadOnlyList<CorrelationEvidence> Evidence);