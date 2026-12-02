using KeySecurity.Contracts.Events;

namespace KeySecurity.Contracts.Bus;

public sealed record EventFilter(
    IReadOnlySet<EventCategory>? Categories = null,
    IReadOnlySet<SeverityLevel>? MinSeverities = null,
    IReadOnlySet<string>? SourceModules = null,
    string? CorrelationId = null);

public interface IEventBus
{
    ValueTask PublishAsync(SecurityEvent evt, CancellationToken ct = default);
    IAsyncEnumerable<SecurityEvent> SubscribeAsync(EventFilter filter, CancellationToken ct = default);
    ValueTask<IDisposable> SubscribeAsync(EventFilter filter, Func<SecurityEvent, ValueTask> handler, CancellationToken ct = default);
}