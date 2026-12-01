using KeySecurity.Intelligence.Core.Models;

namespace KeySecurity.Intelligence.Core.Abstractions;

public interface IResearcher
{
    Task<InvestigationReport> InvestigateAsync(
        SecurityIncident incident,
        IReadOnlyCollection<SecurityEvent> events,
        CancellationToken cancellationToken = default);
}
