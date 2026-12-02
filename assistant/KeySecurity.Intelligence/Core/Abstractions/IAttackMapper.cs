using KeySecurity.Intelligence.Core.Models;

namespace KeySecurity.Intelligence.Core.Abstractions;

/// <summary>
/// Contrat extensible du service de correspondance avec MITRE ATT&amp;CK.
/// Ne doit jamais simuler une connexion ou inventer des techniques lorsqu'aucun référentiel n'est configuré.
/// </summary>
public interface IAttackMapper
{
    bool IsConfigured { get; }
    string ProviderName { get; }

    Task<AttackMappingResult> MapAsync(
        IReadOnlyCollection<SecurityEvent> events,
        CorrelationResult? correlationResult = null,
        CancellationToken cancellationToken = default);
}
