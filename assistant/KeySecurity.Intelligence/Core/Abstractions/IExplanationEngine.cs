using KeySecurity.Intelligence.Core.Models;

namespace KeySecurity.Intelligence.Core.Abstractions;

public interface IExplanationEngine
{
    string ExplainAlert(SecurityAlert alert);
    string ExplainProposal(RemediationProposal proposal);
}

/// <summary>
/// Extension traçable permettant de justifier les conclusions et propositions avec provenance complète.
/// </summary>
public interface ITraceableExplanationEngine : IExplanationEngine
{
    DecisionExplanation ExplainInvestigation(
        InvestigationReport report,
        M1PolicyDecision? m1Decision = null);

    DecisionExplanation ExplainProposalDetailed(
        RemediationProposal proposal,
        InvestigationReport? report = null,
        M1PolicyDecision? m1Decision = null);

    DecisionExplanation ExplainAlertDetailed(
        SecurityAlert alert,
        CorrelationResult? correlationResult = null,
        M1PolicyDecision? m1Decision = null);
}
