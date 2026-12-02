using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using KeySecurity.Intelligence.Core.Models;

namespace KeySecurity.EDR.ProcessMonitoring;

/// <summary>
/// Collecteur réel Windows utilisant ETW (Event Tracing for Windows) et Event Log.
/// Collecte en temps réel les événements de processus du système Windows.
/// </summary>
public sealed class WindowsETWCollector : IEndpointTelemetryCollector, IDisposable
{
    public bool IsLiveCollectorAvailable => OperatingSystem.IsWindows();
    public string CollectorName => "Windows ETW (Event Tracing for Windows) + Security Event Log";

    public IReadOnlyList<string> RequiredWindowsPermissions { get; } =
    [
        "Administrator (SeDebugPrivilege)",
        "Accès à Event Log (Security)",
        "Accès à Process Tree via WMI"
    ];

    private readonly string _hostId;
    private readonly EventLogWatcher? _securityLogWatcher;
    private readonly EventLogWatcher? _systemLogWatcher;
    private readonly object _lockObj = new();
    private volatile bool _disposed;

    public WindowsETWCollector(string hostId = "localhost")
    {
        _hostId = hostId ?? throw new ArgumentNullException(nameof(hostId));

        if (IsLiveCollectorAvailable)
        {
            try
            {
                // Initialiser les watchers pour les logs système
                var securityQuery = new EventLogQuery("Security", PathType.LogName, 
                    "*[System[(EventID=4688 or EventID=4689 or EventID=4648)]]");
                _securityLogWatcher = new EventLogWatcher(securityQuery);

                var systemQuery = new EventLogQuery("System", PathType.LogName,
                    "*[System[(EventID=1)]]");
                _systemLogWatcher = new EventLogWatcher(systemQuery);
            }
            catch (Exception ex)
            {
                // Si les permissions manquent, les watchers resteront null
                Debug.WriteLine($"[EDR] Collecteur ETW partiellement disponible: {ex.Message}");
            }
        }
    }

    /// <summary>
    /// Collecte les événements de processus depuis Event Log Windows.
    /// </summary>
    public async Task<EndpointTelemetryBatch> CollectAsync(
        string hostId,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(hostId))
            throw new ArgumentException("L'identifiant d'hôte est requis.", nameof(hostId));

        if (_disposed)
            throw new ObjectDisposedException(nameof(WindowsETWCollector));

        cancellationToken.ThrowIfCancellationRequested();

        var events = new List<SecurityEvent>();

        // Collecter depuis Event Log si disponible
        if (IsLiveCollectorAvailable)
        {
            await Task.Run(() =>
            {
                try
                {
                    // Collecter événements de création de processus (4688)
                    var processCreationEvents = CollectProcessCreationEvents(hostId, cancellationToken);
                    events.AddRange(processCreationEvents);

                    // Collecter processus actifs
                    var runningProcessEvents = CollectRunningProcessEvents(hostId, cancellationToken);
                    events.AddRange(runningProcessEvents);

                    // Collecter événements d'accès au registre
                    var registryAccessEvents = CollectRegistryAccessEvents(hostId, cancellationToken);
                    events.AddRange(registryAccessEvents);

                    // Collecter événements réseau (connexions)
                    var networkEvents = CollectNetworkEvents(hostId, cancellationToken);
                    events.AddRange(networkEvents);
                }
                catch (UnauthorizedAccessException)
                {
                    Debug.WriteLine("[EDR] Permissions insuffisantes pour accéder aux événements");
                }
                catch (Exception ex)
                {
                    Debug.WriteLine($"[EDR] Erreur collecte ETW: {ex.Message}");
                }
            }, cancellationToken);
        }

        return new EndpointTelemetryBatch(
            IsCollectorAvailable: IsLiveCollectorAvailable && events.Count > 0,
            CollectorName: CollectorName,
            CollectedAt: DateTimeOffset.UtcNow,
            Events: events.AsReadOnly(),
            LimitationNote: !IsLiveCollectorAvailable ? "Windows ETW non disponible sur cette plateforme" : null);
    }

    private List<SecurityEvent> CollectProcessCreationEvents(string hostId, CancellationToken ct)
    {
        var events = new List<SecurityEvent>();

        try
        {
            var query = new EventLogQuery("Security", PathType.LogName, "*[System[EventID=4688]]");
            query.ReverseDirection = true;

            using (var reader = new EventLogReader(query))
            {
                EventRecord? eventRecord;
                int count = 0;

                while ((eventRecord = reader.ReadEvent()) != null && count < 50 && !ct.IsCancellationRequested)
                {
                    try
                    {
                        var properties = eventRecord.Properties;
                        string? processName = properties.Count > 5 ? properties[5].Value?.ToString() : null;
                        string? commandLine = properties.Count > 8 ? properties[8].Value?.ToString() : null;

                        if (!string.IsNullOrEmpty(processName))
                        {
                            events.Add(new SecurityEvent
                            {
                                EventType = "ProcessCreated",
                                Source = "Windows_ETW_4688",
                                Details = $"Process: {processName}, CommandLine: {commandLine ?? "N/A"}",
                                Timestamp = eventRecord.TimeCreated ?? DateTimeOffset.UtcNow,
                                HostId = hostId,
                                Severity = "Low"
                            });
                            count++;
                        }
                    }
                    catch
                    {
                        // Continuer en cas d'erreur de parsing
                    }
                }
            }
        }
        catch (UnauthorizedAccessException)
        {
            Debug.WriteLine("[EDR] Accès refusé à Security Event Log (4688)");
        }

        return events;
    }

    private List<SecurityEvent> CollectRunningProcessEvents(string hostId, CancellationToken ct)
    {
        var events = new List<SecurityEvent>();

        try
        {
            var processes = Process.GetProcesses();
            var suspiciousProcesses = new[] { "cmd", "powershell", "wscript", "cscript", "regsvcs" };

            foreach (var proc in processes)
            {
                if (ct.IsCancellationRequested) break;

                try
                {
                    var procName = proc.ProcessName.ToLower();
                    if (suspiciousProcesses.Contains(procName))
                    {
                        events.Add(new SecurityEvent
                        {
                            EventType = "SuspiciousProcessRunning",
                            Source = "Windows_Process_Monitor",
                            Details = $"Process: {proc.ProcessName} (PID: {proc.Id}), Path: {proc.MainModule?.FileName ?? "N/A"}",
                            Timestamp = DateTimeOffset.UtcNow,
                            HostId = hostId,
                            Severity = "Medium"
                        });
                    }
                }
                catch
                {
                    // Accès à certains processus système peut être refusé
                }
                finally
                {
                    proc.Dispose();
                }
            }
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"[EDR] Erreur collecte processus: {ex.Message}");
        }

        return events;
    }

    private List<SecurityEvent> CollectRegistryAccessEvents(string hostId, CancellationToken ct)
    {
        var events = new List<SecurityEvent>();

        try
        {
            var query = new EventLogQuery("Security", PathType.LogName, "*[System[EventID=4657]]");
            query.ReverseDirection = true;

            using (var reader = new EventLogReader(query))
            {
                EventRecord? eventRecord;
                int count = 0;

                while ((eventRecord = reader.ReadEvent()) != null && count < 20 && !ct.IsCancellationRequested)
                {
                    try
                    {
                        events.Add(new SecurityEvent
                        {
                            EventType = "RegistryAccess",
                            Source = "Windows_ETW_4657",
                            Details = $"Registry modification detected: {eventRecord.Description?.Substring(0, 100) ?? "N/A"}",
                            Timestamp = eventRecord.TimeCreated ?? DateTimeOffset.UtcNow,
                            HostId = hostId,
                            Severity = "Medium"
                        });
                        count++;
                    }
                    catch
                    {
                        // Continuer
                    }
                }
            }
        }
        catch (UnauthorizedAccessException)
        {
            Debug.WriteLine("[EDR] Accès refusé à Security Event Log (4657)");
        }

        return events;
    }

    private List<SecurityEvent> CollectNetworkEvents(string hostId, CancellationToken ct)
    {
        var events = new List<SecurityEvent>();

        try
        {
            var query = new EventLogQuery("Security", PathType.LogName, "*[System[EventID=5156 or EventID=5157]]");
            query.ReverseDirection = true;

            using (var reader = new EventLogReader(query))
            {
                EventRecord? eventRecord;
                int count = 0;

                while ((eventRecord = reader.ReadEvent()) != null && count < 30 && !ct.IsCancellationRequested)
                {
                    try
                    {
                        events.Add(new SecurityEvent
                        {
                            EventType = "NetworkConnection",
                            Source = "Windows_ETW_5156",
                            Details = $"Network activity: {eventRecord.Description?.Substring(0, 100) ?? "N/A"}",
                            Timestamp = eventRecord.TimeCreated ?? DateTimeOffset.UtcNow,
                            HostId = hostId,
                            Severity = "Low"
                        });
                        count++;
                    }
                    catch
                    {
                        // Continuer
                    }
                }
            }
        }
        catch (UnauthorizedAccessException)
        {
            Debug.WriteLine("[EDR] Accès refusé à Security Event Log (5156)");
        }

        return events;
    }

    public void Dispose()
    {
        lock (_lockObj)
        {
            if (_disposed) return;
            _disposed = true;

            _securityLogWatcher?.Dispose();
            _systemLogWatcher?.Dispose();
        }
    }
}
