using System.Collections.Concurrent;
using KeySecurity.Contracts.Bus;
using KeySecurity.Contracts.Events;
using KeySecurity.Contracts.Sandbox;

namespace KeySecurity.Sandbox;

/// <summary>
/// Écoute les événements Download/Created du bus (émis par M1) et publie des événements Download/Detected avec le verdict.
/// Sans ProgressiveDownloadAnalyzer : le fichier est analysé tout de suite (il est supposé terminé).
/// Avec : chaque téléchargement est suivi en arrière-plan, avec une alerte précoce (phase early_warning) puis un verdict final (phase final).
/// Ne prend aucune action sur le système.
/// </summary>
public sealed class SandboxBusSubscriber : IAsyncDisposable
{
    private readonly IEventBus _bus;
    private readonly ISandboxAnalyzer _analyzer;
    private readonly ProgressiveDownloadAnalyzer? _progressive;
    private readonly SemaphoreSlim _watchGate;
    private readonly CancellationTokenSource _cts = new();
    private readonly ConcurrentDictionary<Task, byte> _watches = new();
    private IDisposable? _subscription;

    public SandboxBusSubscriber(IEventBus bus, ISandboxAnalyzer analyzer,
        ProgressiveDownloadAnalyzer? progressive = null, int maxConcurrentWatches = 8)
    {
        _bus = bus ?? throw new ArgumentNullException(nameof(bus));
        _analyzer = analyzer ?? throw new ArgumentNullException(nameof(analyzer));
        if (maxConcurrentWatches < 1)
            throw new ArgumentOutOfRangeException(nameof(maxConcurrentWatches));
        _progressive = progressive;
        _watchGate = new SemaphoreSlim(maxConcurrentWatches, maxConcurrentWatches);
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
        if (string.IsNullOrWhiteSpace(path))
            return;

        evt.Metadata.TryGetValue("source_url", out var sourceUrl);
        var request = new SandboxRequest(path, null, sourceUrl, evt.CorrelationId ?? evt.Id.ToString());

        if (_progressive is not null)
        {
            // Un téléchargement peut durer longtemps : on ne bloque pas le traitement des autres événements.
            var watch = Task.Run(() => WatchDownloadAsync(request));
            _watches[watch] = 0;
            _ = watch.ContinueWith(t => _watches.TryRemove(t, out _), TaskScheduler.Default);
            return;
        }

        if (!File.Exists(path))
            return;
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

    private async Task WatchDownloadAsync(SandboxRequest request)
    {
        try
        {
            await _watchGate.WaitAsync(_cts.Token);
        }
        catch (OperationCanceledException)
        {
            return;
        }

        try
        {
            await foreach (var progress in _progressive!.WatchAsync(request, _cts.Token))
            {
                var evt = SandboxEventFactory.CreateFromProgress(progress, request);
                if (evt is not null)
                    await _bus.PublishAsync(evt, _cts.Token);
            }
        }
        catch (OperationCanceledException)
        {
            // arrêt demandé
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // fichier devenu inaccessible pendant l'analyse finale : pas de verdict, pas de crash
        }
        finally
        {
            _watchGate.Release();
        }
    }

    public async ValueTask DisposeAsync()
    {
        _subscription?.Dispose();
        _subscription = null;
        _cts.Cancel();
        try
        {
            await Task.WhenAll(_watches.Keys).WaitAsync(TimeSpan.FromSeconds(5));
        }
        catch (Exception ex) when (ex is TimeoutException or OperationCanceledException)
        {
            // les surveillances restantes s'arrêteront d'elles-mêmes
        }
        _cts.Dispose();
        _watchGate.Dispose();
    }
}
