using System.Diagnostics;
using Grpc.Core;
using Grpc.Net.Client;
using KeySecurity.IPC.Events;

namespace KeySecurity.Agent;

public class Worker(ILogger<Worker> logger) : BackgroundService
{
    private static readonly string[] SuspiciousLocations =
    {
        @"\AppData\Local\Temp\",
        @"\Downloads\",
        @"\Users\Public\",
        @"\Windows\Temp\"
    };

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var channel = GrpcChannel.ForAddress("http://localhost:50051");
        var client = new EventService.EventServiceClient(channel);

        // 1. Signaler le démarrage de l'agent
        var startupRequest = new SecurityEventRequest
        {
            Id = Guid.NewGuid().ToString(),
            Timestamp = DateTimeOffset.UtcNow.ToString("O"),
            Category = 6,
            Type = 4,
            Severity = 0,
            SourceModule = "Agent",
            Host = Environment.MachineName,
            ProcessName = "KeySecurity.Agent",
            ProcessId = Environment.ProcessId
        };

        startupRequest.Metadata["kind"] = "agent_started";
        startupRequest.Metadata["description"] =
            "L'agent KEYSECURITY a démarré.";

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var response = await client.PublishEventAsync(
                    startupRequest,
                    cancellationToken: stoppingToken);

                if (response.Success)
                {
                    logger.LogInformation(
                        "Agent connecté à IPC : {Message}",
                        response.Message);
                    break;
                }

                logger.LogWarning(
                    "IPC a refusé l'événement : {Message}",
                    response.Message);
            }
            catch (RpcException ex) when (
                ex.StatusCode != StatusCode.Cancelled)
            {
                logger.LogWarning(
                    "Connexion IPC impossible : {Message}. Nouvelle tentative dans 5 secondes.",
                    ex.Status.Detail);
            }

            await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken);
        }

        // 2. Enregistrer les processus déjà actifs
        var knownProcesses = new HashSet<string>();

        foreach (var process in Process.GetProcesses())
        {
            try
            {
                knownProcesses.Add(
                    $"{process.Id}_{process.StartTime.ToUniversalTime().Ticks}");
            }
            catch
            {
                // Certains processus Windows sont protégés.
            }
            finally
            {
                process.Dispose();
            }
        }

        logger.LogInformation(
            "Surveillance démarrée : {Count} processus recensés.",
            knownProcesses.Count);

        // 3. Observer les nouveaux processus
        while (!stoppingToken.IsCancellationRequested)
        {
            await Task.Delay(TimeSpan.FromSeconds(2), stoppingToken);

            foreach (var process in Process.GetProcesses())
            {
                try
                {
                    int processId = process.Id;
                    string processName = process.ProcessName;
                    long startTicks = process.StartTime.ToUniversalTime().Ticks;

                    string processKey = $"{processId}_{startTicks}";

                    if (!knownProcesses.Add(processKey))
                        continue;

                    // 4. Récupérer le chemin de l'exécutable
                    string executablePath = "";

                    try
                    {
                        executablePath = process.MainModule?.FileName ?? "";
                    }
                    catch
                    {
                        logger.LogDebug(
                            "Chemin inaccessible pour le processus {Name} ({Id}).",
                            processName,
                            processId);
                    }

                    // 5. Analyser l'emplacement
                    bool suspiciousLocation = IsSuspiciousLocation(executablePath);

                    int severity = suspiciousLocation ? 1 : 0;

                    string eventKind = suspiciousLocation
                        ? "process_started_from_writable_location"
                        : "process_started";

                    string description = suspiciousLocation
                        ? $"Processus lancé depuis un emplacement à vérifier : {processName}"
                        : $"Nouveau processus démarré : {processName}";

                    if (suspiciousLocation)
                    {
                        logger.LogWarning(
                            "Emplacement à vérifier : {Name} - {Path}",
                            processName,
                            executablePath);
                    }
                    else
                    {
                        logger.LogInformation(
                            "Nouveau processus : {Name} (PID : {Id})",
                            processName,
                            processId);
                    }

                    // 6. Construire l'événement
                    var request = new SecurityEventRequest
                    {
                        Id = Guid.NewGuid().ToString(),
                        Timestamp = DateTimeOffset.UtcNow.ToString("O"),
                        Category = 0,
                        Type = 3,
                        Severity = severity,
                        SourceModule = "ProcessMonitor",
                        Host = Environment.MachineName,
                        ProcessName = processName,
                        ProcessId = processId
                    };

                    request.Metadata["kind"] = eventKind;
                    request.Metadata["description"] = description;
                    request.Metadata["executable_path"] = executablePath;
                    request.Metadata["analysis_result"] = suspiciousLocation
                        ? "Emplacement à vérifier"
                        : "Aucun indicateur détecté par cette règle";

                    if (suspiciousLocation)
                    {
                        request.Metadata["detection_rule"] =
                            "WRITABLE_DIRECTORY_EXECUTION";
                    }

                    // 7. Envoyer l'événement à IPC
                    try
                    {
                        var response = await client.PublishEventAsync(
                            request,
                            cancellationToken: stoppingToken);

                        if (response.Success)
                        {
                            logger.LogInformation(
                                "Événement transmis à IPC : {Name} - Gravité {Severity}",
                                processName,
                                severity);
                        }
                        else
                        {
                            logger.LogWarning(
                                "IPC a refusé l'événement : {Message}",
                                response.Message);
                        }
                    }
                    catch (RpcException ex) when (
                        ex.StatusCode != StatusCode.Cancelled)
                    {
                        logger.LogWarning(
                            "Transmission impossible pour {Name} : {Message}",
                            processName,
                            ex.Status.Detail);
                    }
                }
                catch (Exception ex)
                {
                    logger.LogDebug(
                        "Informations du processus indisponibles : {Message}",
                        ex.Message);
                }
                finally
                {
                    process.Dispose();
                }
            }
        }
    }

    private static bool IsSuspiciousLocation(string executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
            return false;

        return SuspiciousLocations.Any(location =>
            executablePath.Contains(
                location,
                StringComparison.OrdinalIgnoreCase));
    }
}