namespace KeySecurity.Intelligence.Core.Models;

public enum RemediationActionType
{
    RequestQuarantine,
    RequestProcessTermination,
    RequestNetworkIsolation,
    RequestConfigurationChange,
    RequestFurtherAnalysis
}

public enum ProposalRisk { Low, Moderate, High, Critical }

public sealed record RemediationProposal(
    Guid ProposalId,
    DateTimeOffset CreatedAt,
    Guid IncidentId,
    RemediationActionType ActionType,
    ProposalRisk Risk,
    string Target,
    string Rationale,
    IReadOnlyList<string> Preconditions,
    bool RequiresUserApproval = true);
