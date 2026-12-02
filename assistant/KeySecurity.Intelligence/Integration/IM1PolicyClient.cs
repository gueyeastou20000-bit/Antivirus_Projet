using KeySecurity.Intelligence.Core.Models;

namespace KeySecurity.Intelligence.Integration;

// Adapter boundary only. M1's actual transport and contract must be agreed before implementation.
public interface IM1PolicyClient
{
    Task SubmitProposalAsync(
        RemediationProposal proposal,
        CancellationToken cancellationToken = default);
}
