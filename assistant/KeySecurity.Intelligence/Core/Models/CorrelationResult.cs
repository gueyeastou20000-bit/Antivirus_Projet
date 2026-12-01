namespace KeySecurity.Intelligence.Core.Models;

public sealed record CorrelationResult(
    DateTimeOffset AnalyzedAt,
    IReadOnlyList<CorrelatedEventGroup> Groups,
    IReadOnlyList<Guid> UncorrelatedEventIds);