using KeySecurity.Contracts.Actions;
using KeySecurity.Contracts.Events;
using KeySecurity.Contracts.Policy;
namespace KeySecurity.Core.Actions;
public sealed class ActionExecutor(IPolicyEngine engine, IPolicyService policyService) : IActionExecutor
{
    public async Task<ActionDecision> RequestAsync(ProposedAction action, CancellationToken ct = default)
    {
        var policy = await policyService.GetPolicyAsync(ct);
        var risk = engine.EvaluateRisk(action, policy);
        if (risk == ActionRisk.Forbidden) return new(action.Id, DecisionOutcome.Denied, "Action forbidden by policy.", DateTimeOffset.UtcNow);
        if (!engine.IsAutoAuthorized(action, policy)) return new(action.Id, DecisionOutcome.PendingUserConfirmation, "User approval required.", DateTimeOffset.UtcNow);
        return new(action.Id, DecisionOutcome.Executed, "Authorized by policy.", DateTimeOffset.UtcNow);
    }
}
