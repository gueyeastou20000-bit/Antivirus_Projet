using KeySecurity.Intelligence.Core.Models;

namespace KeySecurity.Intelligence.Core.Abstractions;

/// <summary>
/// Contrat du moteur de reconstitution chronologique des incidents.
/// </summary>
public interface IIncidentReconstructor
{
    Task<IncidentTimeline> ReconstructAsync(
        SecurityIncident incident,
        IReadOnlyCollection<SecurityEvent> events,
        CorrelationResult? correlationResult = null,
        CancellationToken cancellationToken = default);
}
