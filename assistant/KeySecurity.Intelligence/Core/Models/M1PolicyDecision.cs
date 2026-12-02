namespace KeySecurity.Intelligence.Core.Models;

/// <summary>
/// Statut de décision retourné par M1 (autorité de politique et d'exécution).
/// </summary>
public enum M1DecisionStatus
{
    Pending,
    Approved,
    Rejected,
    Deferred,
    ExecutedByM1
}

/// <summary>
/// Représentation traçable de la décision finale de M1 sur une proposition de remédiation.
/// </summary>
public sealed record M1PolicyDecision(
    Guid ProposalId,
    M1DecisionStatus Status,
    DateTimeOffset DecidedAt,
    string DecidedBy,
    string? PolicyRuleId = null,
    string? Reason = null);
