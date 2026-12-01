using System.Runtime.CompilerServices;
using System.Threading.Channels;

namespace KeySecurity.Ngav;

public enum NgavObservedEventKind
{
    ProcessStarted,
    FileCreated,
    FileModified,
    FileRenamed,
    FileDeleted,
    SandboxVerdictReceived
}

/// <summary>Événement d'entrée normalisé à partir du bus M1 ou du flux de résultats M3.</summary>
public sealed record NgavObservedEvent
{
    public required NgavObservedEventKind Kind { get; init; }
    public DateTimeOffset Timestamp { get; init; } = DateTimeOffset.UtcNow;
    public string SourceEventId { get; init; } = string.Empty;
    public int ProcessId { get; init; }
    public string ProcessName { get; init; } = string.Empty;
    public string? CommandLine { get; init; }
    public string? Path { get; init; }
    public string? PreviousPath { get; init; }
    public string? Sha256 { get; init; }
    public SandboxVerdictKind? SandboxVerdict { get; init; }
    public double? SandboxConfidence { get; init; }
}

/// <summary>Signal NGAV normalisé, prêt à être transmis à M4.</summary>
public sealed record NgavNormalizedSignal(
    Guid Id,
    DateTimeOffset Timestamp,
    string SourceEventId,
    string Detector,
    string Category,
    double Confidence,
    int ProcessId,
    string ProcessName,
    string? TargetPath,
    string? Evidence);

public enum NgavAlertSeverity { Low, Medium, High, Critical }

/// <summary>Alerte NGAV à publier sur le bus M1 et dans l'historique M5.</summary>
public sealed record NgavAlert(
    Guid Id,
    DateTimeOffset Timestamp,
    NgavAlertSeverity Severity,
    string Title,
    string SourceEventId,
    int ProcessId,
    string ProcessName,
    string? TargetPath,
    IReadOnlyList<DetectionSignal> Evidence);

public sealed record NgavResponseProposal(
    string Action,
    bool RequiresUserApproval,
    string Target,
    double Confidence,
    string Justification,
    IReadOnlyList<DetectionSignal> Evidence);

/// <summary>Adaptateurs à fournir par M1 pour son bus et par M3 pour son flux de verdicts.</summary>
public interface INgavEventSource
{
    IAsyncEnumerable<NgavObservedEvent> SubscribeAsync(CancellationToken cancellationToken = default);
}

public interface INgavAlertSink
{
    ValueTask PublishAsync(NgavAlert alert, CancellationToken cancellationToken = default);
}

public interface INgavSignalSink
{
    ValueTask PublishAsync(NgavNormalizedSignal signal, CancellationToken cancellationToken = default);
}

public interface INgavResponseProposalSink
{
    ValueTask ProposeAsync(NgavResponseProposal proposal, CancellationToken cancellationToken = default);
}

/// <summary>
/// Adapte un abonnement de bus externe sans l'importer dans la branche NGAV. M1 fournit le subscribe
/// de son IEventBus et le mapper vers le modèle d'entrée NGAV.
/// </summary>
public sealed class EventBusNgavSource<TEvent> : INgavEventSource
{
    private readonly Func<Func<TEvent, ValueTask>, CancellationToken, ValueTask<IDisposable>> _subscribe;
    private readonly Func<TEvent, NgavObservedEvent?> _map;

    public EventBusNgavSource(
        Func<Func<TEvent, ValueTask>, CancellationToken, ValueTask<IDisposable>> subscribe,
        Func<TEvent, NgavObservedEvent?> map)
    {
        _subscribe = subscribe ?? throw new ArgumentNullException(nameof(subscribe));
        _map = map ?? throw new ArgumentNullException(nameof(map));
    }

    public async IAsyncEnumerable<NgavObservedEvent> SubscribeAsync(
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        var channel = Channel.CreateBounded<NgavObservedEvent>(new BoundedChannelOptions(1024)
        {
            FullMode = BoundedChannelFullMode.Wait,
            SingleReader = true,
            SingleWriter = false
        });

        ValueTask OnEvent(TEvent value)
        {
            var mapped = _map(value);
            return mapped is null
                ? ValueTask.CompletedTask
                : channel.Writer.WriteAsync(mapped, cancellationToken);
        }

        using var subscription = await _subscribe(OnEvent, cancellationToken).ConfigureAwait(false);
        try
        {
            await foreach (var observedEvent in channel.Reader.ReadAllAsync(cancellationToken).ConfigureAwait(false))
                yield return observedEvent;
        }
        finally
        {
            channel.Writer.TryComplete();
        }
    }
}

/// <summary>Convertit les catégories/types M1 vers les événements compris par NGAV.</summary>
public static class NgavM1EventMapper
{
    public static NgavObservedEvent? Map(
        Guid id,
        string category,
        string type,
        DateTimeOffset timestamp,
        int processId,
        string processName,
        string? commandLine = null,
        string? targetPath = null,
        string? previousPath = null,
        string? sha256 = null,
        IReadOnlyDictionary<string, string>? metadata = null)
    {
        var kind = (category, type) switch
        {
            ("Process", "Executed") or ("Process", "Created") => NgavObservedEventKind.ProcessStarted,
            ("File", "Created") => NgavObservedEventKind.FileCreated,
            ("File", "Modified") => NgavObservedEventKind.FileModified,
            ("File", "Deleted") => NgavObservedEventKind.FileDeleted,
            ("File", "Renamed") => NgavObservedEventKind.FileRenamed,
            ("Download", _) => NgavObservedEventKind.FileCreated,
            _ => (NgavObservedEventKind?)null
        };

        if (kind is null)
            return null;
        if (string.IsNullOrWhiteSpace(commandLine) && metadata is not null &&
            metadata.TryGetValue("commandLine", out var commandLineValue))
            commandLine = commandLineValue;
        if (string.IsNullOrWhiteSpace(previousPath) && metadata is not null &&
            metadata.TryGetValue("previousPath", out var previousPathValue))
            previousPath = previousPathValue;

        return new NgavObservedEvent
        {
            Kind = kind.Value,
            Timestamp = timestamp,
            SourceEventId = id.ToString("D"),
            ProcessId = processId,
            ProcessName = processName,
            CommandLine = commandLine,
            Path = targetPath,
            PreviousPath = previousPath,
            Sha256 = sha256
        };
    }
}

/// <summary>Heuristiques basées sur les événements processus déjà collectés par M1.</summary>
public sealed class ProcessBehaviorAnalyzer
{
    public IReadOnlyList<DetectionSignal> Analyze(NgavObservedEvent observedEvent)
    {
        ArgumentNullException.ThrowIfNull(observedEvent);
        if (observedEvent.Kind != NgavObservedEventKind.ProcessStarted)
            return [];

        var command = observedEvent.CommandLine ?? string.Empty;
        var process = Path.GetFileNameWithoutExtension(observedEvent.ProcessName ?? string.Empty) ?? string.Empty;
        var signals = new List<DetectionSignal>();
        if (command.Contains("-encodedcommand", StringComparison.OrdinalIgnoreCase) ||
            command.Contains("-enc ", StringComparison.OrdinalIgnoreCase))
            signals.Add(new DetectionSignal("process_encoded_powershell", 0.45, "behavior", observedEvent.ProcessName));
        if (command.Contains("downloadstring", StringComparison.OrdinalIgnoreCase) &&
            (command.Contains("iex", StringComparison.OrdinalIgnoreCase) || command.Contains("invoke-expression", StringComparison.OrdinalIgnoreCase)))
            signals.Add(new DetectionSignal("process_download_then_execute", 0.75, "behavior", observedEvent.ProcessName));
        if (process.Equals("mshta", StringComparison.OrdinalIgnoreCase) &&
            (command.Contains("http://", StringComparison.OrdinalIgnoreCase) || command.Contains("https://", StringComparison.OrdinalIgnoreCase)))
            signals.Add(new DetectionSignal("remote_mshta_execution", 0.75, "behavior", observedEvent.ProcessName));
        if (process.Equals("rundll32", StringComparison.OrdinalIgnoreCase) && command.Contains("http", StringComparison.OrdinalIgnoreCase))
            signals.Add(new DetectionSignal("remote_rundll32_execution", 0.65, "behavior", observedEvent.ProcessName));
        return signals;
    }
}

/// <summary>Surveille les rafales d'E/S et les canaris. Ne supprime ni ne restaure de fichier.</summary>
public sealed class RansomwareBehaviorDetector
{
    private readonly object _gate = new();
    private readonly HashSet<string> _canaryPaths;
    private readonly Dictionary<int, ProcessActivity> _activityByProcess = [];
    private readonly TimeSpan _window;
    private readonly int _operationThreshold;

    public RansomwareBehaviorDetector(
        IEnumerable<string>? canaryPaths = null,
        int operationThreshold = 25,
        TimeSpan? window = null)
    {
        if (operationThreshold < 2)
            throw new ArgumentOutOfRangeException(nameof(operationThreshold));
        _operationThreshold = operationThreshold;
        _window = window ?? TimeSpan.FromSeconds(10);
        if (_window <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(window));
        _canaryPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var path in canaryPaths ?? [])
        {
            if (!string.IsNullOrWhiteSpace(path))
                _canaryPaths.Add(NormalizePath(path));
        }
    }

    public IReadOnlyList<DetectionSignal> Analyze(NgavObservedEvent observedEvent)
    {
        ArgumentNullException.ThrowIfNull(observedEvent);
        if (!IsFileOperation(observedEvent.Kind) || observedEvent.ProcessId <= 0)
            return [];

        string? normalizedPath = null;
        if (!string.IsNullOrWhiteSpace(observedEvent.Path))
        {
            try
            {
                normalizedPath = NormalizePath(observedEvent.Path);
            }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
            {
                // L'événement reste compté dans la rafale, même si son chemin ne peut pas être comparé à un canari.
            }
        }
        var signals = new List<DetectionSignal>();
        lock (_gate)
        {
            var now = observedEvent.Timestamp;
            if (!_activityByProcess.TryGetValue(observedEvent.ProcessId, out var activity))
            {
                if (_activityByProcess.Count >= 4096)
                {
                    var oldest = _activityByProcess.MinBy(pair => pair.Value.LastSeen).Key;
                    _activityByProcess.Remove(oldest);
                }
                activity = new ProcessActivity();
                _activityByProcess[observedEvent.ProcessId] = activity;
            }

            activity.LastSeen = now;
            while (activity.FileOperations.TryPeek(out var timestamp) && now - timestamp > _window)
                activity.FileOperations.Dequeue();
            activity.FileOperations.Enqueue(now);

            if (normalizedPath is not null && _canaryPaths.Contains(normalizedPath))
                signals.Add(new DetectionSignal("ransomware_canary_touched", 1.0, "behavior", observedEvent.Path));

            if (!activity.BurstReported && activity.FileOperations.Count >= _operationThreshold)
            {
                activity.BurstReported = true;
                signals.Add(new DetectionSignal(
                    "ransomware_file_operation_burst", 0.85, "behavior",
                    $"pid={observedEvent.ProcessId};operations={activity.FileOperations.Count};window={_window.TotalSeconds:F0}s"));
            }
            else if (activity.FileOperations.Count < _operationThreshold)
            {
                activity.BurstReported = false;
            }
        }
        return signals;
    }

    private static bool IsFileOperation(NgavObservedEventKind kind) => kind is
        NgavObservedEventKind.FileCreated or NgavObservedEventKind.FileModified or
        NgavObservedEventKind.FileRenamed or NgavObservedEventKind.FileDeleted;

    private static string NormalizePath(string path)
    {
        var fullPath = Path.GetFullPath(path);
        var root = Path.GetPathRoot(fullPath);
        return string.Equals(fullPath, root, StringComparison.OrdinalIgnoreCase)
            ? fullPath
            : fullPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
    }

    private sealed class ProcessActivity
    {
        public Queue<DateTimeOffset> FileOperations { get; } = new();
        public DateTimeOffset LastSeen { get; set; }
        public bool BurstReported { get; set; }
    }
}

/// <summary>
/// Consomme les événements fournis par M1/M3, publie signaux et alertes, et ne fait que proposer les réponses.
/// M1 peut mapper ses SecurityEvent (Category/Type/Actor/Target/Metadata) vers NgavObservedEvent.
/// </summary>
public sealed class NgavEventMonitor
{
    private readonly INgavEventSource _eventSource;
    private readonly INgavSignalSink _signalSink;
    private readonly INgavAlertSink _alertSink;
    private readonly INgavResponseProposalSink? _responseSink;
    private readonly SandboxVerdictCache _sandboxVerdictCache;
    private readonly ProcessBehaviorAnalyzer _processAnalyzer;
    private readonly RansomwareBehaviorDetector _ransomwareDetector;

    public NgavEventMonitor(
        INgavEventSource eventSource,
        INgavSignalSink signalSink,
        INgavAlertSink alertSink,
        SandboxVerdictCache sandboxVerdictCache,
        INgavResponseProposalSink? responseSink = null,
        ProcessBehaviorAnalyzer? processAnalyzer = null,
        RansomwareBehaviorDetector? ransomwareDetector = null)
    {
        _eventSource = eventSource ?? throw new ArgumentNullException(nameof(eventSource));
        _signalSink = signalSink ?? throw new ArgumentNullException(nameof(signalSink));
        _alertSink = alertSink ?? throw new ArgumentNullException(nameof(alertSink));
        _sandboxVerdictCache = sandboxVerdictCache ?? throw new ArgumentNullException(nameof(sandboxVerdictCache));
        _responseSink = responseSink;
        _processAnalyzer = processAnalyzer ?? new ProcessBehaviorAnalyzer();
        _ransomwareDetector = ransomwareDetector ?? new RansomwareBehaviorDetector();
    }

    public async Task RunAsync(CancellationToken cancellationToken = default)
    {
        await foreach (var observedEvent in _eventSource.SubscribeAsync(cancellationToken).WithCancellation(cancellationToken))
            await ProcessAsync(observedEvent, cancellationToken).ConfigureAwait(false);
    }

    public async ValueTask ProcessAsync(NgavObservedEvent observedEvent, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(observedEvent);
        var signals = new List<DetectionSignal>();
        if (observedEvent.Kind == NgavObservedEventKind.SandboxVerdictReceived)
        {
            if (SandboxVerdictCache.IsSha256(observedEvent.Sha256) &&
                observedEvent.SandboxVerdict is { } verdict && Enum.IsDefined(verdict) &&
                observedEvent.SandboxConfidence is { } confidence && double.IsFinite(confidence) && confidence is >= 0 and <= 1)
            {
                _sandboxVerdictCache.Store(new NgavSandboxVerdict(observedEvent.Sha256!, verdict, confidence, observedEvent.Timestamp));
                signals.Add(new DetectionSignal($"sandbox_verdict_{verdict.ToString().ToLowerInvariant()}", confidence, "sandbox", observedEvent.Sha256));
            }
            else
            {
                signals.Add(new DetectionSignal("sandbox_verdict_invalid", 0.0, "sandbox", observedEvent.SourceEventId));
            }
        }

        signals.AddRange(_processAnalyzer.Analyze(observedEvent));
        signals.AddRange(_ransomwareDetector.Analyze(observedEvent));
        if (signals.Count == 0)
            return;

        var normalized = signals.Select(signal => new NgavNormalizedSignal(
            Guid.NewGuid(), observedEvent.Timestamp, observedEvent.SourceEventId, signal.Name, signal.Group,
            signal.Weight, observedEvent.ProcessId, observedEvent.ProcessName,
            observedEvent.Path ?? observedEvent.PreviousPath, signal.Value)).ToArray();
        foreach (var signal in normalized)
            await _signalSink.PublishAsync(signal, cancellationToken).ConfigureAwait(false);

        var actionableSignals = signals.Where(signal => signal.Weight >= 0.35).ToArray();
        if (actionableSignals.Length == 0)
            return;

        var confidenceScore = actionableSignals.Max(signal => signal.Weight);
        var severity = confidenceScore >= 0.95 ? NgavAlertSeverity.Critical
            : confidenceScore >= 0.75 ? NgavAlertSeverity.High
            : confidenceScore >= 0.5 ? NgavAlertSeverity.Medium
            : NgavAlertSeverity.Low;
        var title = observedEvent.Kind == NgavObservedEventKind.SandboxVerdictReceived
            ? "Verdict défavorable reçu du sandbox"
            : actionableSignals.Any(signal => signal.Name.Contains("ransomware", StringComparison.Ordinal))
                ? "Activité potentielle de ransomware"
                : "Comportement suspect de processus";
        var alert = new NgavAlert(
            Guid.NewGuid(), observedEvent.Timestamp, severity,
            title,
            observedEvent.SourceEventId, observedEvent.ProcessId, observedEvent.ProcessName,
            observedEvent.Path ?? observedEvent.PreviousPath, actionableSignals);
        await _alertSink.PublishAsync(alert, cancellationToken).ConfigureAwait(false);

        if (_responseSink is null)
            return;

        if (actionableSignals.Any(signal => signal.Name == "ransomware_canary_touched"))
        {
            await _responseSink.ProposeAsync(new NgavResponseProposal(
                "SuspendProcess", true, $"pid:{observedEvent.ProcessId}", confidenceScore,
                "Un fichier canari a été touché ; suspendre le processus via la politique supervisée M1.",
                actionableSignals), cancellationToken).ConfigureAwait(false);
        }

        var responseTarget = observedEvent.Path ?? observedEvent.PreviousPath;
        if (string.IsNullOrWhiteSpace(responseTarget) ||
            !actionableSignals.Any(signal => signal.Name == "ransomware_file_operation_burst"))
            return;

        await _responseSink.ProposeAsync(new NgavResponseProposal(
            "RestoreFromBackup", true, responseTarget, confidenceScore,
            "Une rafale d'opérations fichiers est détectée ; restaurer le fichier depuis une sauvegarde via la politique supervisée M1.",
            actionableSignals), cancellationToken).ConfigureAwait(false);
    }
}
