using KeySecurity.Intelligence.Core.Abstractions;
using KeySecurity.Intelligence.Core.Models;

namespace KeySecurity.Intelligence.SecurityResearcher.EventAnalysis;

/// <summary>
/// Première version robuste du moteur de corrélation déterministe.
/// Les relations sont établies à partir d'indices vérifiables.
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
        // dans une fenêtre temporelle limitée.
        var processGroups = eventList
            .Where(e =>
                e.ProcessId.HasValue &&
                e.ProcessId.Value > 0 &&
                !string.IsNullOrWhiteSpace(e.HostId))
            .GroupBy(e => (
                HostId: e.HostId.Trim().ToUpperInvariant(),
                ProcessId: e.ProcessId!.Value,
                ProcessName: NormalizeProcessName(e.ProcessName)));

        foreach (var processGroup in processGroups)
        {
            cancellationToken.ThrowIfCancellationRequested();

            foreach (var temporalGroup in CreateTemporalGroups(
                processGroup,
                _processCorrelationWindow))
            {
                if (temporalGroup.Length < 2)
                    continue;

                groups.Add(CreateGroup(
                    temporalGroup,
                    CorrelationType.SameProcess,
                    CorrelationStrength.Moderate,
                    $"Même hôte, PID et nom de processus, dans une fenêtre de {_processCorrelationWindow.TotalMinutes:g} minute(s)."));
            }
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

    private static IReadOnlyList<SecurityEvent[]> CreateTemporalGroups(
        IEnumerable<SecurityEvent> events,
        TimeSpan maxWindow)
    {
        var ordered = events
            .OrderBy(e => e.Timestamp)
            .ToArray();

        var result = new List<SecurityEvent[]>();
        var currentGroup = new List<SecurityEvent>();
        DateTimeOffset? groupStart = null;

        foreach (var currentEvent in ordered)
        {
            if (groupStart is null ||
                currentEvent.Timestamp - groupStart.Value <= maxWindow)
            {
                currentGroup.Add(currentEvent);
                groupStart ??= currentEvent.Timestamp;
            }
            else
            {
                result.Add(currentGroup.ToArray());

                currentGroup = [currentEvent];
                groupStart = currentEvent.Timestamp;
            }
        }

        if (currentGroup.Count > 0)
            result.Add(currentGroup.ToArray());

        return result;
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
            Evidence: [evidence]);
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