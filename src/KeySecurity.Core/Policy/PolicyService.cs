using System.Runtime.CompilerServices;
using System.Threading.Channels;
using KeySecurity.Contracts.Actions;
using KeySecurity.Contracts.Events;
using KeySecurity.Contracts.Policy;
namespace KeySecurity.Core.Policy;
public sealed class PolicyService : IPolicyService
{
    private readonly Channel<PendingAction> _pending = Channel.CreateUnbounded<PendingAction>();
    private readonly Dictionary<Guid, PendingAction> _actions = new();
    private PolicySnapshot _policy = new()
    {
        AutoAllowed = new HashSet<ActionKind> { ActionKind.QuarantineFile, ActionKind.SuspendProcess },
        SupervisedOnly = new HashSet<ActionKind> { ActionKind.DeleteFile, ActionKind.ModifyRegistry, ActionKind.DisableService, ActionKind.RemoveStartupEntry, ActionKind.ModifySystemFile, ActionKind.RepairSoftware, ActionKind.RestoreFromBackup, ActionKind.BlockNetworkConnection },
        Forbidden = new HashSet<ActionKind>(), MinConfidenceForAuto = 0.9, AllowAutoOnCriticalSeverity = false
    };
    public Task<SecurityPosture> GetPostureAsync(CancellationToken ct) => Task.FromResult(new SecurityPosture(0, _actions.Count, DateTimeOffset.MinValue, Array.Empty<string>(), Array.Empty<string>()));
    public Task<PolicySnapshot> GetPolicyAsync(CancellationToken ct) => Task.FromResult(_policy);
    public Task UpdatePolicyAsync(PolicyUpdate update, CancellationToken ct) => Task.CompletedTask;
    public Task<ConsentDecision> RespondToPendingActionAsync(Guid actionId, bool approved, string? userNote, CancellationToken ct)
    {
        if (!_actions.Remove(actionId)) throw new KeyNotFoundException($"Pending action {actionId} was not found.");
        return Task.FromResult(new ConsentDecision(actionId, approved, userNote, DateTimeOffset.UtcNow));
    }
    public async IAsyncEnumerable<PendingAction> StreamPendingActionsAsync([EnumeratorCancellation] CancellationToken ct)
    { await foreach (var action in _pending.Reader.ReadAllAsync(ct)) yield return action; }
    public ValueTask QueuePendingActionAsync(ProposedAction action, CancellationToken ct = default)
    {
        var pending = new PendingAction(action.Id, action.Kind.ToString(), action.TargetDescription, action.Justification, action.Evidence, action.ProposedAt);
        _actions[action.Id] = pending;
        return _pending.Writer.WriteAsync(pending, ct);
    }
}
