using System.Diagnostics;
using System.Runtime.CompilerServices;
using KeySecurity.Contracts.Sandbox;

namespace KeySecurity.Sandbox;

public enum DownloadPhase
{
    /// <summary>Analyse partielle faite, rien d'alarmant (ou nouvel indice mineur).</summary>
    InProgress,
    /// <summary>Le début du fichier est déjà suspect : alerte émise avant la fin du téléchargement.</summary>
    EarlyWarning,
    /// <summary>Téléchargement terminé et analysé : rapport et score KDI complets.</summary>
    Completed,
    /// <summary>Surveillance arrêtée sans verdict final (délai dépassé ou fichier disparu).</summary>
    Abandoned
}

public sealed record DownloadProgress(
    DownloadPhase Phase,
    string Path,
    long BytesSeen,
    double PartialRisk,
    IReadOnlyList<SandboxIndicator> PartialIndicators,
    KdiScore? FinalScore = null,
    SandboxReport? FinalReport = null,
    string? Reason = null);

public sealed class ProgressiveDownloadOptions
{
    public TimeSpan PollInterval { get; init; } = TimeSpan.FromMilliseconds(500);

    /// <summary>Durée sans changement de taille avant de considérer le fichier comme terminé.</summary>
    public TimeSpan StableFor { get; init; } = TimeSpan.FromSeconds(3);

    /// <summary>Durée maximale de surveillance d'un téléchargement.</summary>
    public TimeSpan MaxWait { get; init; } = TimeSpan.FromMinutes(30);

    /// <summary>Taille du début de fichier analysé pendant le téléchargement.</summary>
    public int MaxPrefixBytes { get; init; } = 1024 * 1024;

    /// <summary>Risque partiel à partir duquel une alerte précoce est émise.</summary>
    public double EarlyWarningThreshold { get; init; } = 0.50;
}

/// <summary>
/// KDI progressif : suit un fichier pendant qu'il est écrit, analyse son début à mesure qu'il arrive,
/// alerte tôt si ce début est suspect, puis lance l'analyse complète quand le téléchargement est terminé.
/// Les navigateurs et clients torrent écrivent d'abord sous un nom temporaire (.crdownload, .part, .!qB...) : le suivi passe au nom final au renommage.
/// </summary>
public sealed class ProgressiveDownloadAnalyzer
{
    private static readonly string[] TemporaryExtensions =
    {
        // navigateurs
        ".crdownload", ".part", ".partial", ".download", ".opdownload", ".filepart", 
        // clients torrent (uTorrent, qBittorrent, BitComet) et divers
        ".!ut", ".!qb", ".bc!", ".tmp"
    };

    private readonly ISandboxAnalyzer _sandbox;
    private readonly ProgressiveDownloadOptions _options;

    public ProgressiveDownloadAnalyzer(ISandboxAnalyzer sandbox, ProgressiveDownloadOptions? options = null)
    {
        _sandbox = sandbox ?? throw new ArgumentNullException(nameof(sandbox));
        _options = options ?? new ProgressiveDownloadOptions();
        if (_options.PollInterval <= TimeSpan.Zero || _options.StableFor < TimeSpan.Zero || _options.MaxWait <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(options), "Les durées doivent être positives.");
        if (_options.MaxPrefixBytes < 1)
            throw new ArgumentOutOfRangeException(nameof(options), "MaxPrefixBytes doit être au moins 1.");
    }

    public async IAsyncEnumerable<DownloadProgress> WatchAsync(SandboxRequest request, [EnumeratorCancellation] CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        var path = request.FilePath;
        var clock = Stopwatch.StartNew();
        var sinceChange = Stopwatch.StartNew();
        long lastLength = -1;
        var analyzedBytes = 0;
        var everSeen = false;
        var warned = false;
        var reported = false;
        var known = new HashSet<string>();
        IReadOnlyList<SandboxIndicator> current = Array.Empty<SandboxIndicator>();
        var risk = 0.0;

        while (true)
        {
            ct.ThrowIfCancellationRequested();

            if (clock.Elapsed > _options.MaxWait)
            {
                yield return new DownloadProgress(DownloadPhase.Abandoned, path, Math.Max(lastLength, 0), risk, current, Reason: "timeout");
                yield break;
            }

            path = ResolveFinalPath(path);
            var info = new FileInfo(path);
            if (!info.Exists)
            {
                if (everSeen)
                {
                    yield return new DownloadProgress(DownloadPhase.Abandoned, path, Math.Max(lastLength, 0), risk, current, Reason: "file_removed");
                    yield break;
                }
                await Task.Delay(_options.PollInterval, ct);
                continue;
            }

            everSeen = true;
            var length = info.Length;
            var displayName = DisplayName(request, path);

            if (length != lastLength)
            {
                lastLength = length;
                sinceChange.Restart();

                if (length > 0 && analyzedBytes < _options.MaxPrefixBytes)
                {
                    var found = await TryInspectPrefixAsync(path, displayName, ct);
                    if (found is not null)
                    {
                        analyzedBytes = (int)Math.Min(length, _options.MaxPrefixBytes);
                        current = found;
                        risk = StaticSandboxAnalyzer.NoisyOr(found);

                        var hasNewIndicator = false;
                        foreach (var indicator in found)
                            if (known.Add(indicator.Name))
                                hasNewIndicator = true;

                        if (!warned && risk >= _options.EarlyWarningThreshold)
                        {
                            warned = true;
                            reported = true;
                            yield return new DownloadProgress(DownloadPhase.EarlyWarning, path, length, risk, current);
                        }
                        else if (!reported || hasNewIndicator)
                        {
                            reported = true;
                            yield return new DownloadProgress(DownloadPhase.InProgress, path, length, risk, current);
                        }
                    }
                }
            }
            else if (sinceChange.Elapsed >= _options.StableFor && !IsTemporaryName(path) && CanReadWithoutWriters(path))
            {
                // La source vient de la demande, sinon de la marque Mark-of-the-Web posée par le navigateur à la fin du téléchargement.
                var sourceUrl = request.SourceUrl ?? MarkOfTheWeb.SourceUrl(MarkOfTheWeb.TryRead(path));
                var finalRequest = request with { FilePath = path, OriginalFileName = displayName, SourceUrl = sourceUrl };
                var report = await _sandbox.AnalyzeAsync(finalRequest, ct);
                var score = KdiAnalyzer.Score(report, sourceUrl);
                yield return new DownloadProgress(DownloadPhase.Completed, path, length, report.RiskScore, report.Indicators, score, report);
                yield break;
            }

            await Task.Delay(_options.PollInterval, ct);
        }
    }

    /// <summary>Si le fichier temporaire du navigateur a été renommé, retourne le nom final ; sinon le chemin d'origine.</summary>
    public static string ResolveFinalPath(string path)
    {
        var extension = Path.GetExtension(path);
        if (IsTemporaryExtension(extension) && !File.Exists(path))
        {
            var finalPath = path[..^extension.Length];
            if (File.Exists(finalPath))
                return finalPath;
        }
        return path;
    }

    private static bool IsTemporaryName(string path) => IsTemporaryExtension(Path.GetExtension(path));

    private static bool IsTemporaryExtension(string extension) =>
        TemporaryExtensions.Contains(extension, StringComparer.OrdinalIgnoreCase);

    /// <summary>Nom utilisé pour les règles d'extension : le nom d'origine fourni, sinon le nom du fichier sans suffixe temporaire.</summary>
    private static string DisplayName(SandboxRequest request, string path)
    {
        if (!string.IsNullOrWhiteSpace(request.OriginalFileName))
            return request.OriginalFileName;
        var name = Path.GetFileName(path);
        var extension = Path.GetExtension(name);
        return IsTemporaryExtension(extension) && name.Length > extension.Length ? name[..^extension.Length] : name;
    }

    private async Task<IReadOnlyList<SandboxIndicator>?> TryInspectPrefixAsync(string path, string displayName, CancellationToken ct)
    {
        try
        {
            await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete, 4096, useAsync: true);
            var wanted = (int)Math.Min(stream.Length, _options.MaxPrefixBytes);
            var buffer = new byte[wanted];
            var read = 0;
            while (read < wanted)
            {
                var count = await stream.ReadAsync(buffer.AsMemory(read, wanted - read), ct);
                if (count == 0)
                    break;
                read += count;
            }
            return PartialInspector.Inspect(buffer, read, displayName);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null; // fichier momentanément indisponible : on réessaiera au prochain changement
        }
    }

    /// <summary>Ouvrir en lecture en refusant l'écriture à autrui échoue tant que le navigateur écrit encore.</summary>
    private static bool CanReadWithoutWriters(string path)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }
}
