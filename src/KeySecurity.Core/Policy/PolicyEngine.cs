using KeySecurity.Contracts.Actions;
using KeySecurity.Contracts.Events;
using KeySecurity.Contracts.Policy;
namespace KeySecurity.Core.Policy;
public sealed class PolicyEngine : IPolicyEngine
{
    public ActionRisk EvaluateRisk(ProposedAction action, PolicySnapshot policy)
    {
        if (policy.Forbidden.Contains(action.Kind)) return ActionRisk.Forbidden;
        if (policy.SupervisedOnly.Contains(action.Kind)) return ActionRisk.Supervised;
        return policy.AutoAllowed.Contains(action.Kind) ? ActionRisk.Auto : ActionRisk.Forbidden;
    }
    public bool IsAutoAuthorized(ProposedAction action, PolicySnapshot policy) =>
        EvaluateRisk(action, policy) == ActionRisk.Auto && action.Confidence >= policy.MinConfidenceForAuto && action.Risk == ActionRisk.Auto;
}
