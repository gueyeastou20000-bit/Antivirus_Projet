using KeySecurity.Contracts.Actions;
using KeySecurity.Contracts.Events;

namespace KeySecurity.Contracts.Policy;

public sealed record PolicySnapshot
{
    public required IReadOnlySet<ActionKind> AutoAllowed { get; init; }
    public required IReadOnlySet<ActionKind> SupervisedOnly { get; init; }
    public required IReadOnlySet<ActionKind> Forbidden { get; init; }
    public required double MinConfidenceForAuto { get; init; }
    public required bool AllowAutoOnCriticalSeverity { get; init; }
}

public sealed record SecurityPosture(
    int ActiveThreats, int PendingActions, DateTimeOffset LastScan,
    IReadOnlyList<string> OpenPorts, IReadOnlyList<string> Vulnerabilities);

public sealed record PolicyUpdate(IReadOnlyDictionary<ActionKind, ActionRisk> Risks);

public sealed record ConsentDecision(Guid ActionId, bool Approved, string? UserNote, DateTimeOffset At);

public interface IPolicyService
{
    Task<SecurityPosture> GetPostureAsync(CancellationToken ct);
    Task<PolicySnapshot> GetPolicyAsync(CancellationToken ct);
    Task UpdatePolicyAsync(PolicyUpdate update, CancellationToken ct);
    Task<ConsentDecision> RespondToPendingActionAsync(Guid actionId, bool approved, string? userNote, CancellationToken ct);
    IAsyncEnumerable<PendingAction> StreamPendingActionsAsync(CancellationToken ct);
}

public interface IPolicyEngine
{
    ActionRisk EvaluateRisk(ProposedAction action, PolicySnapshot policy);
    bool IsAutoAuthorized(ProposedAction action, PolicySnapshot policy);
}