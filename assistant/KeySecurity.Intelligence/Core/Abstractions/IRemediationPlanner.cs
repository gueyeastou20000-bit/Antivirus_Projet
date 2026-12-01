using KeySecurity.Intelligence.Core.Models;

namespace KeySecurity.Intelligence.Core.Abstractions;

// This component creates proposals only. It must never execute system actions.
public interface IRemediationPlanner
{
    Task<IReadOnlyList<RemediationProposal>> CreateProposalsAsync(
        SecurityIncident incident,
        InvestigationReport report,
        CancellationToken cancellationToken = default);
}
