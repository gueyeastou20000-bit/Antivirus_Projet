using KeySecurity.Intelligence.Core.Abstractions;
using KeySecurity.Intelligence.Core.Models;

namespace KeySecurity.Intelligence.ExplanationEngine;

public sealed class BasicExplanationEngine : IExplanationEngine
{
    public string ExplainAlert(SecurityAlert alert) =>
        $"{alert.Title}. Severity: {alert.Severity}. Confidence: {alert.Confidence}. " +
        $"Evidence items: {alert.Evidence.Count}. {alert.Description}";

    public string ExplainProposal(RemediationProposal proposal) =>
        $"{proposal.ActionType} is proposed for {proposal.Target}. " +
        $"Reason: {proposal.Rationale} Risk: {proposal.Risk}. " +
        (proposal.RequiresUserApproval ? "Approval is required." : "Approval requirement must be confirmed by M1.");
}
