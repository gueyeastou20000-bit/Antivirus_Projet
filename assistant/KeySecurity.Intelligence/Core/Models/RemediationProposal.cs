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

public enum ProposalPriority { Low, Medium, High, Urgent }

public sealed record RemediationProposal(
    Guid ProposalId,
    DateTimeOffset CreatedAt,
    Guid IncidentId,
    RemediationActionType ActionType,
    ProposalRisk Risk,
    string Target,
    string Rationale,
    IReadOnlyList<string> Preconditions,
    bool RequiresUserApproval = true)
{
    public ProposalPriority Priority { get; init; } = ProposalPriority.Medium;
    public bool IsReversible { get; init; } = true;
    public string ReversibilityDetails { get; init; } = string.Empty;
    public IReadOnlyList<string> SideEffectsAndRisks { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> ValidationChecklist { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> SourceEvidenceIds { get; init; } = Array.Empty<string>();
    public bool RequiresM1PolicyApproval { get; init; } = true;
}
