
using KeySecurity.Intelligence.Core.Abstractions;
using KeySecurity.Intelligence.Core.Models;

namespace KeySecurity.Intelligence.SecurityResearcher.EventAnalysis;

/// <summary>
/// Moteur de corrélation déterministe basé sur des indices vérifiables.
/// Les relations temporelles sont établies entre des paires d'événements.
/// Les groupes sont ensuite construits à partir des relations directes.
/// </summary>
public sealed class HybridEventCorrelator : IEventCorrelator
{
    private readonly TimeSpan _processCorrelationWindow;

    public HybridEventCorrelator(TimeSpan? processCorrelationWindow = null)
    {
        _processCorrelationWindow =
            processCorrelationWindow ?? TimeSpan.FromMinutes(5);

        if (_processCorrelationWindow <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(
                nameof(processCorrelationWindow),
                "La fenêtre temporelle doit être supérieure à zéro.");
        }
    }

    public Task<CorrelationResult> CorrelateAsync(
        IReadOnlyCollection<SecurityEvent> events,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(events);
        cancellationToken.ThrowIfCancellationRequested();

        var eventList = events.ToArray();

        if (eventList.Any(e => e is null))
        {
            throw new ArgumentException(
                "La collection contient un événement null.",
                nameof(events));
        }

        if (eventList.Select(e => e.EventId).Distinct().Count()
            != eventList.Length)
        {
            throw new ArgumentException(
                "La collection contient plusieurs événements avec le même EventId.",
                nameof(events));
        }

        var groups = new List<CorrelatedEventGroup>();

        // RÈGLE 1 : même empreinte SHA-256 valide.
        var hashGroups = eventList
            .Where(e => IsValidSha256(e.Sha256))
            .GroupBy(
                e => e.Sha256!.Trim(),
                StringComparer.OrdinalIgnoreCase);

        foreach (var group in hashGroups.Where(g => g.Count() >= 2))
        {
            cancellationToken.ThrowIfCancellationRequested();

            groups.Add(CreateGroup(
                group,
                CorrelationType.SameFileHash,
                CorrelationStrength.Strong,
                "Les événements présentent la même empreinte SHA-256 valide."));
        }

        // RÈGLE 2 : même chemin de fichier normalisé.
        var fileGroups = eventList
            .Where(e => !string.IsNullOrWhiteSpace(e.FilePath))
            .GroupBy(
                e => NormalizeFilePath(e.FilePath!),
                StringComparer.OrdinalIgnoreCase);

        foreach (var group in fileGroups.Where(g => g.Count() >= 2))
        {
            cancellationToken.ThrowIfCancellationRequested();

            groups.Add(CreateGroup(
                group,
                CorrelationType.SameFilePath,
                CorrelationStrength.Moderate,
                "Les événements font référence au même chemin normalisé."));
        }

        // RÈGLE 3 : même hôte, PID et nom de processus,
        // avec corrélation temporelle pair-à-pair.

        // RÈGLE 3 : même hôte, PID et nom de processus,
        // avec corrélation temporelle pair-à-pair.
        var processGroups = eventList
            .Where(e =>
                e.ProcessId.HasValue &&
                e.ProcessId.Value > 0 &&
                !string.IsNullOrWhiteSpace(e.HostId) &&
                e.ProcessStartTime.HasValue)
            .GroupBy(e => (
                HostId: e.HostId.Trim().ToUpperInvariant(),
                ProcessId: e.ProcessId!.Value,
                ProcessName: NormalizeProcessName(e.ProcessName),
                ProcessStartTime: e.ProcessStartTime!.Value));

        // Un événement peut appartenir à plusieurs groupes.
        foreach (var processGroup in processGroups)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var processCorrelationGroups = CreatePairwiseProcessGroups(
                processGroup,
                _processCorrelationWindow,
                cancellationToken);

            groups.AddRange(processCorrelationGroups);
        }


        // Un événement peut appartenir à plusieurs groupes.
        var correlatedEventIds = groups
            .SelectMany(g => g.EventIds)
            .ToHashSet();

        var uncorrelatedEventIds = eventList
            .Where(e => !correlatedEventIds.Contains(e.EventId))
            .Select(e => e.EventId)
            .ToArray();

        return Task.FromResult(new CorrelationResult(
            DateTimeOffset.UtcNow,
            groups,
            uncorrelatedEventIds));
    }

    /// <summary>
    /// Construit les relations temporelles directes entre les événements,
    /// puis regroupe les événements appartenant à une même composante connexe.
    /// </summary>
    private static IReadOnlyList<CorrelatedEventGroup>
        CreatePairwiseProcessGroups(
            IEnumerable<SecurityEvent> events,
            TimeSpan maxWindow,
            CancellationToken cancellationToken)
    {
        var ordered = events
            .OrderBy(e => e.Timestamp)
            .ToArray();

        var parent = Enumerable.Range(0, ordered.Length).ToArray();
        var rank = new int[ordered.Length];

        var evidenceByPair = new List<CorrelationEvidence>();

        // Comparaison de chaque paire d'événements.
        for (var i = 0; i < ordered.Length; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();

            for (var j = i + 1; j < ordered.Length; j++)
            {
                cancellationToken.ThrowIfCancellationRequested();

                var elapsed = ordered[j].Timestamp - ordered[i].Timestamp;

                // Les événements sont triés chronologiquement.
                // Si la fenêtre est dépassée, les suivants le seront aussi.
                if (elapsed > maxWindow)
                    break;

                var first = ordered[i];
                var second = ordered[j];

                // Chaque relation directe possède sa propre preuve.
                evidenceByPair.Add(new CorrelationEvidence(
                    EvidenceId: Guid.NewGuid().ToString("N"),
                    Type: CorrelationType.SameProcess,
                    Description:
                        $"Même hôte, PID et nom de processus. " +
                        $"Écart temporel : {elapsed.TotalMinutes:g} minute(s).",
                    RelatedEventIds:
                        new[] { first.EventId, second.EventId },
                    Strength: CorrelationStrength.Moderate));

                Union(parent, rank, i, j);
            }
        }

        // Construction des composantes connexes.
        var components = Enumerable.Range(0, ordered.Length)
            .Where(i => Find(parent, i) == i)
            .ToArray();

        var result = new List<CorrelatedEventGroup>();

        foreach (var root in components)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var indexes = Enumerable.Range(0, ordered.Length)
                .Where(i => Find(parent, i) == root)
                .ToArray();

            if (indexes.Length < 2)
                continue;

            var eventIds = indexes
                .Select(i => ordered[i].EventId)
                .ToArray();

            var eventIdSet = eventIds.ToHashSet();

            // Ne conserve que les preuves directes de cette composante.
            var componentEvidence = evidenceByPair
                .Where(e => e.RelatedEventIds.All(
                    eventIdSet.Contains))
                .ToArray();

            result.Add(new CorrelatedEventGroup(
                GroupId: Guid.NewGuid(),
                EventIds: eventIds,
                Evidence: componentEvidence));
        }

        return result;
    }

    /// <summary>
    /// Recherche la racine d'un élément avec compression de chemin.
    /// </summary>
    private static int Find(int[] parent, int item)
    {
        if (parent[item] != item)
            parent[item] = Find(parent, parent[item]);

        return parent[item];
    }

    /// <summary>
    /// Fusionne deux composantes avec union par rang.
    /// </summary>
    private static void Union(
        int[] parent,
        int[] rank,
        int first,
        int second)
    {
        var rootFirst = Find(parent, first);
        var rootSecond = Find(parent, second);

        if (rootFirst == rootSecond)
            return;

        if (rank[rootFirst] < rank[rootSecond])
        {
            parent[rootFirst] = rootSecond;
        }
        else if (rank[rootFirst] > rank[rootSecond])
        {
            parent[rootSecond] = rootFirst;
        }
        else
        {
            parent[rootSecond] = rootFirst;
            rank[rootFirst]++;
        }
    }

    private static CorrelatedEventGroup CreateGroup(
        IEnumerable<SecurityEvent> events,
        CorrelationType type,
        CorrelationStrength strength,
        string description)
    {
        var eventIds = events
            .Select(e => e.EventId)
            .Distinct()
            .ToArray();

        var evidence = new CorrelationEvidence(
            EvidenceId: Guid.NewGuid().ToString("N"),
            Type: type,
            Description: description,
            RelatedEventIds: eventIds,
            Strength: strength);

        return new CorrelatedEventGroup(
            GroupId: Guid.NewGuid(),
            EventIds: eventIds,
            Evidence: new[] { evidence });
    }

    private static bool IsValidSha256(string? hash)
    {
        if (string.IsNullOrWhiteSpace(hash))
            return false;

        var value = hash.Trim();

        return value.Length == 64 &&
               value.All(Uri.IsHexDigit);
    }

    private static string NormalizeFilePath(string path)
    {
        return path.Trim().Replace('/', '\\');
    }

    private static string NormalizeProcessName(string? processName)
    {
        return processName?.Trim().ToUpperInvariant() ?? string.Empty;
    }
}
