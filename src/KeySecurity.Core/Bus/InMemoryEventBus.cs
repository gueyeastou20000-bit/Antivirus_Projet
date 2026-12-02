using System.Threading.Channels;
using KeySecurity.Contracts.Bus;
using KeySecurity.Contracts.Events;

namespace KeySecurity.Core.Bus;

public sealed class InMemoryEventBus : IEventBus
{
    private readonly System.Collections.Concurrent.ConcurrentDictionary<Guid, Channel<SecurityEvent>> _subscribers = new();
    public ValueTask PublishAsync(SecurityEvent evt, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(evt);
        foreach (var channel in _subscribers.Values) channel.Writer.TryWrite(evt);
        return ValueTask.CompletedTask;
    }
    public async IAsyncEnumerable<SecurityEvent> SubscribeAsync(EventFilter filter, [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken ct = default)
    {
        var id = Guid.NewGuid(); var channel = Channel.CreateUnbounded<SecurityEvent>(); _subscribers[id] = channel;
        try { await foreach (var evt in channel.Reader.ReadAllAsync(ct)) if (Matches(evt, filter)) yield return evt; }
        finally { _subscribers.TryRemove(id, out _); channel.Writer.TryComplete(); }
    }
    public ValueTask<IDisposable> SubscribeAsync(EventFilter filter, Func<SecurityEvent, ValueTask> handler, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(handler);
        var id = Guid.NewGuid(); var channel = Channel.CreateUnbounded<SecurityEvent>(); _subscribers[id] = channel;
        _ = Task.Run(async () => { try { await foreach (var evt in channel.Reader.ReadAllAsync(ct)) if (Matches(evt, filter)) await handler(evt); } catch (OperationCanceledException) when (ct.IsCancellationRequested) { } finally { _subscribers.TryRemove(id, out _); } });
        return ValueTask.FromResult<IDisposable>(new Subscription(() => { _subscribers.TryRemove(id, out _); channel.Writer.TryComplete(); }));
    }
    private static bool Matches(SecurityEvent evt, EventFilter filter) =>
        (filter.Categories is null || filter.Categories.Contains(evt.Category)) &&
        (filter.MinSeverities is null || filter.MinSeverities.Contains(evt.Severity)) &&
        (filter.SourceModules is null || filter.SourceModules.Contains(evt.SourceModule)) &&
        (filter.CorrelationId is null || filter.CorrelationId == evt.CorrelationId);
    private sealed class Subscription(Action dispose) : IDisposable
    {
        private int _disposed;
        public void Dispose() { if (Interlocked.Exchange(ref _disposed, 1) == 0) dispose(); }
    }
}
