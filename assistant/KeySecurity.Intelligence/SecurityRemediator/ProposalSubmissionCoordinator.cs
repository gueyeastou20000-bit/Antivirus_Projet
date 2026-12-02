using KeySecurity.Intelligence.Core.Models;
using KeySecurity.Intelligence.Integration;

namespace KeySecurity.Intelligence.SecurityRemediator;

/// <summary>
/// Résultat de transmission d'une proposition vers M1.
/// M4 ne réalise jamais l'exécution ; il consigne uniquement l'envoi vers l'autorité M1.
/// </summary>
public sealed record ProposalSubmissionRecord(
    Guid ProposalId,
    RemediationActionType ActionType,
    string Target,
    DateTimeOffset SubmittedAt,
    bool SubmittedToM1);

/// <summary>
/// Coordinateur de soumission des propositions de remédiation vers M1.
/// </summary>
public sealed class ProposalSubmissionCoordinator
{
    private readonly IM1PolicyClient _m1PolicyClient;

    public ProposalSubmissionCoordinator(IM1PolicyClient m1PolicyClient)
    {
        _m1PolicyClient = m1PolicyClient ?? throw new ArgumentNullException(nameof(m1PolicyClient));
    }

    public async Task<IReadOnlyList<ProposalSubmissionRecord>> SubmitProposalsAsync(
        IEnumerable<RemediationProposal> proposals,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(proposals);
        cancellationToken.ThrowIfCancellationRequested();

        var records = new List<ProposalSubmissionRecord>();
        foreach (var proposal in proposals)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (proposal is null)
                throw new ArgumentException("La liste contient une proposition null.", nameof(proposals));

            if (!proposal.RequiresM1PolicyApproval)
            {
                throw new InvalidOperationException(
                    $"La proposition {proposal.ProposalId} doit obligatoirement passer par l'approbation de politique M1.");
            }

            await _m1PolicyClient.SubmitProposalAsync(proposal, cancellationToken);
            records.Add(new ProposalSubmissionRecord(
                proposal.ProposalId,
                proposal.ActionType,
                proposal.Target,
                DateTimeOffset.UtcNow,
                SubmittedToM1: true));
        }

        return records;
    }
}
