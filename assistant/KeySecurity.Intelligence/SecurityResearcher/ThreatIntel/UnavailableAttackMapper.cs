using KeySecurity.Intelligence.Core.Abstractions;
using KeySecurity.Intelligence.Core.Models;

namespace KeySecurity.Intelligence.SecurityResearcher.ThreatIntel;

/// <summary>
/// Implémentation par défaut lorsque aucun référentiel MITRE ATT&amp;CK n'est configuré.
/// Ne simule aucune connexion et ne fabrique aucune attribution tactique.
/// </summary>
public sealed class UnavailableAttackMapper : IAttackMapper
{
    public bool IsConfigured => false;
    public string ProviderName => "None (unconfigured)";

    public Task<AttackMappingResult> MapAsync(
        IReadOnlyCollection<SecurityEvent> events,
        CorrelationResult? correlationResult = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(events);
        cancellationToken.ThrowIfCancellationRequested();

        return Task.FromResult(new AttackMappingResult(
            IsAvailable: false,
            ProviderName: ProviderName,
            Mappings: Array.Empty<AttackMappingReference>(),
            LimitationNote: "Aucun référentiel MITRE ATT&CK externe n'est intégré ou configuré ; aucune technique ATT&CK n'a été inventée."));
    }
}
