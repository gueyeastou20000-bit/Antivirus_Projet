using System.Collections.Concurrent;
using KeySecurity.Contracts.Sandbox;

namespace KeySecurity.Sandbox;

public sealed class CachingSandboxOptions
{
    /// <summary>Durée de validité d'un rapport en cache.</summary>
    public TimeSpan TimeToLive { get; init; } = TimeSpan.FromHours(1);

    /// <summary>Nombre maximal de rapports gardés en mémoire.</summary>
    public int MaxEntries { get; init; } = 1000;

    /// <summary>Nombre maximal d'analyses simultanées sur la machine.</summary>
    public int MaxConcurrentAnalyses { get; init; } = 2;
}

/// <summary>
/// Décorateur d'ISandboxAnalyzer : met les rapports en cache, fusionne les demandes identiques
/// simultanées en une seule analyse et limite le nombre d'analyses en parallèle.
/// La clé de cache est (chemin complet, taille, date de modification, nom d'origine) :
/// un fichier modifié ou encore en cours de téléchargement est donc ré-analysé.
/// </summary>
public sealed class CachingSandboxAnalyzer : ISandboxAnalyzer, IDisposable
{
    private sealed record Entry(Lazy<Task<SandboxReport>> Report, DateTimeOffset CreatedAt);

    private readonly ISandboxAnalyzer _inner;
    private readonly TimeSpan _timeToLive;
    private readonly int _maxEntries;
    private readonly SemaphoreSlim _gate;
    private readonly Func<DateTimeOffset> _utcNow;
    private readonly ConcurrentDictionary<string, Entry> _entries = new();

    public CachingSandboxAnalyzer(ISandboxAnalyzer inner, CachingSandboxOptions? options = null, Func<DateTimeOffset>? utcNow = null)
    {
        _inner = inner ?? throw new ArgumentNullException(nameof(inner));
        options ??= new CachingSandboxOptions();
        if (options.TimeToLive <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(options), "TimeToLive doit être positif.");
        if (options.MaxEntries < 1)
            throw new ArgumentOutOfRangeException(nameof(options), "MaxEntries doit être au moins 1.");
        if (options.MaxConcurrentAnalyses < 1)
            throw new ArgumentOutOfRangeException(nameof(options), "MaxConcurrentAnalyses doit être au moins 1.");

        _timeToLive = options.TimeToLive;
        _maxEntries = options.MaxEntries;
        _gate = new SemaphoreSlim(options.MaxConcurrentAnalyses, options.MaxConcurrentAnalyses);
        _utcNow = utcNow ?? (() => DateTimeOffset.UtcNow);
    }

    public int CachedCount => _entries.Count;

    public async Task<SandboxReport> AnalyzeAsync(SandboxRequest request, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var info = new FileInfo(request.FilePath);
        if (!info.Exists)
            throw new FileNotFoundException("Fichier à analyser introuvable.", request.FilePath);

        var key = string.Join('|', info.FullName, info.Length, info.LastWriteTimeUtc.Ticks, request.OriginalFileName ?? string.Empty);
        var now = _utcNow();

        var candidate = new Entry(new Lazy<Task<SandboxReport>>(() => RunAsync(key, request)), now);
        var entry = _entries.AddOrUpdate(key, candidate, (_, old) => now - old.CreatedAt <= _timeToLive ? old : candidate);

        if (_entries.Count > _maxEntries)
            Trim(now);

        // L'analyse partagée ne dépend pas du jeton d'un appelant : seul l'attente de cet appelant est annulable.
        return await entry.Report.Value.WaitAsync(ct);
    }

    private async Task<SandboxReport> RunAsync(string key, SandboxRequest request)
    {
        await _gate.WaitAsync();
        try
        {
            return await _inner.AnalyzeAsync(request);
        }
        catch
        {
            // Un échec n'est jamais mis en cache.
            _entries.TryRemove(key, out _);
            throw;
        }
        finally
        {
            _gate.Release();
        }
    }

    private void Trim(DateTimeOffset now)
    {
        foreach (var pair in _entries)
            if (now - pair.Value.CreatedAt > _timeToLive)
                _entries.TryRemove(pair.Key, out _);

        if (_entries.Count <= _maxEntries)
            return;

        foreach (var pair in _entries.OrderBy(p => p.Value.CreatedAt).Take(_entries.Count - _maxEntries))
            _entries.TryRemove(pair.Key, out _);
    }

    public void Dispose() => _gate.Dispose();
}
