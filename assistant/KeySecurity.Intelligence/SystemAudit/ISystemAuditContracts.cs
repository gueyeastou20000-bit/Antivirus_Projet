namespace KeySecurity.Intelligence.SystemAudit;

/// <summary>
/// Contrat de collecte en lecture seule pour les ressources système à auditer.
/// M4 ne réalise aucune modification système lors de la collecte.
/// </summary>
public interface ISystemAuditCollector
{
    bool IsAvailable { get; }
    string CollectorName { get; }

    Task<SystemAuditSnapshot> CollectAsync(
        string hostId,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Contrat d'analyse déterministe et traçable d'un instantané d'audit système.
/// </summary>
public interface ISystemAuditAnalyzer
{
    Task<SystemAuditReport> AnalyzeAsync(
        SystemAuditSnapshot snapshot,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Collecteur par défaut lorsqu'aucun collecteur système natif n'est branché.
/// Déclare explicitement toutes les catégories comme non collectées.
/// </summary>
public sealed class UnavailableSystemAuditCollector : ISystemAuditCollector
{
    public bool IsAvailable => false;
    public string CollectorName => "None (no native system collector configured)";

    public Task<SystemAuditSnapshot> CollectAsync(
        string hostId,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(hostId))
            throw new ArgumentException("L'identifiant d'hôte est requis.", nameof(hostId));

        cancellationToken.ThrowIfCancellationRequested();

        var coverage = Enum.GetValues<SystemAuditCategory>()
            .ToDictionary(
                category => category,
                category => new AuditCategoryCoverage(
                    category,
                    AuditCollectionState.NotCollected,
                    CollectorName,
                    "Aucun collecteur système en lecture seule n'est configuré."));

        return Task.FromResult(new SystemAuditSnapshot(
            HostId: hostId.Trim().ToUpperInvariant(),
            CollectedAt: DateTimeOffset.UtcNow,
            Coverage: coverage));
    }
}
