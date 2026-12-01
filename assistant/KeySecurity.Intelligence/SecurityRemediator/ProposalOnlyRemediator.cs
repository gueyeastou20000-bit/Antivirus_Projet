using KeySecurity.Intelligence.Core.Abstractions;
using KeySecurity.Intelligence.Core.Models;

namespace KeySecurity.Intelligence.SecurityRemediator;

// Deliberately proposal-only: M1 remains the sole policy and execution authority.
public sealed class ProposalOnlyRemediator : IRemediationPlanner
{
    public Task<IReadOnlyList<RemediationProposal>> CreateProposalsAsync(
        SecurityIncident incident,
        InvestigationReport report,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (report.Confidence == ConfidenceLevel.Low)
            return Task.FromResult<IReadOnlyList<RemediationProposal>>(
                [CreateFurtherAnalysisProposal(incident, report)]);

        return Task.FromResult<IReadOnlyList<RemediationProposal>>(
            [CreateFurtherAnalysisProposal(incident, report)]);
    }

    private static RemediationProposal CreateFurtherAnalysisProposal(
        SecurityIncident incident,
        InvestigationReport report) =>
        new(
            Guid.NewGuid(),
            DateTimeOffset.UtcNow,
            incident.IncidentId,
            RemediationActionType.RequestFurtherAnalysis,
            ProposalRisk.Low,
            incident.IncidentId.ToString(),
            $"Further validation recommended. Research confidence: {report.Confidence}.",
            ["M1 must validate the request against its policy.", "No action is executed by M4."],
            RequiresUserApproval: true);
}
