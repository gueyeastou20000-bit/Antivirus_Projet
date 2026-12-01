using KeySecurity.Intelligence.Core.Models;

namespace KeySecurity.Intelligence.Core.Abstractions;

public interface IExplanationEngine
{
    string ExplainAlert(SecurityAlert alert);
    string ExplainProposal(RemediationProposal proposal);
}
