using KeySecurity.Intelligence.Core.Models;

namespace KeySecurity.EDR.ProcessMonitoring;

/// <summary>
/// Lot de télémétrie endpoint reçu en lecture seule depuis un collecteur externe ou M1.
/// </summary>
public sealed record EndpointTelemetryBatch(
    bool IsCollectorAvailable,
    string CollectorName,
    DateTimeOffset CollectedAt,
    IReadOnlyList<SecurityEvent> Events,
    string? LimitationNote = null);

/// <summary>
/// Contrat de collecte endpoint en lecture seule.
/// Sépare strictement la future collecte Windows (ETW/WMI/M1) du moteur d'analyse EDR.
/// </summary>
public interface IEndpointTelemetryCollector
{
    bool IsLiveCollectorAvailable { get; }
    string CollectorName { get; }
    IReadOnlyList<string> RequiredWindowsPermissions { get; }

    Task<EndpointTelemetryBatch> CollectAsync(
        string hostId,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Implémentation par défaut lorsqu'aucun collecteur système Windows natif n'est branché.
/// Ne prétend jamais disposer d'une collecte en direct.
/// </summary>
public sealed class UnavailableEndpointTelemetryCollector : IEndpointTelemetryCollector
{
    public bool IsLiveCollectorAvailable => false;
    public string CollectorName => "None (no live Windows telemetry collector configured)";

    public IReadOnlyList<string> RequiredWindowsPermissions { get; } =
    [
        "SeDebugPrivilege / accès lecture seule aux métadonnées processus (fournis via M1)",
        "Accès journalisation ETW / Security Event Log en lecture seule selon politique Windows"
    ];

    public Task<EndpointTelemetryBatch> CollectAsync(
        string hostId,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(hostId))
            throw new ArgumentException("L'identifiant d'hôte est requis.", nameof(hostId));

        cancellationToken.ThrowIfCancellationRequested();

        return Task.FromResult(new EndpointTelemetryBatch(
            IsCollectorAvailable: false,
            CollectorName: CollectorName,
            CollectedAt: DateTimeOffset.UtcNow,
            Events: Array.Empty<SecurityEvent>(),
            LimitationNote: "Aucune collecte Windows native n'est implémentée dans M4 ; les événements doivent être fournis par M1 ou un collecteur autorisé."));
    }
}
