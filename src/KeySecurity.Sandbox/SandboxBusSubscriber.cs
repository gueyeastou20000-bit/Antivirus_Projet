using KeySecurity.Contracts.Bus;
using KeySecurity.Contracts.Events;
using KeySecurity.Contracts.Sandbox;

namespace KeySecurity.Sandbox;

/// <summary>
/// Écoute les événements Download/Created du bus (émis par M1), analyse le fichier
/// et publie un événement Download/Detected avec le verdict. Ne prend aucune action sur le système.
/// </summary>
public sealed class SandboxBusSubscriber : IAsyncDisposable
{
    private readonly IEventBus _bus;
    private readonly ISandboxAnalyzer _analyzer;
    private IDisposable? _subscription;

    public SandboxBusSubscriber(IEventBus bus, ISandboxAnalyzer analyzer)
    {
        _bus = bus ?? throw new ArgumentNullException(nameof(bus));
        _analyzer = analyzer ?? throw new ArgumentNullException(nameof(analyzer));
    }

    public async ValueTask StartAsync(CancellationToken ct = default)
    {
        var filter = new EventFilter(Categories: new HashSet<EventCategory> { EventCategory.Download });
        _subscription = await _bus.SubscribeAsync(filter, HandleAsync, ct);
    }

    private async ValueTask HandleAsync(SecurityEvent evt)
    {
        if (evt.SourceModule == SandboxEventFactory.ModuleName || evt.Type != EventType.Created)
            return;
        var path = evt.Target.Path;
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
            return;

        evt.Metadata.TryGetValue("source_url", out var sourceUrl);
        var request = new SandboxRequest(path, null, sourceUrl, evt.CorrelationId ?? evt.Id.ToString());
        try
        {
            var report = await _analyzer.AnalyzeAsync(request);
            await _bus.PublishAsync(SandboxEventFactory.Create(report, request));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Fichier verrouillé, supprimé ou encore en cours d'écriture : pas de verdict, pas de crash.
        }
    }

    public ValueTask DisposeAsync()
    {
        _subscription?.Dispose();
        _subscription = null;
        return ValueTask.CompletedTask;
    }
}
