using KeySecurity.Intelligence.Core.Abstractions;
using KeySecurity.Intelligence.Core.Models;
using KeySecurity.Intelligence.SecurityResearcher.EventAnalysis;

namespace KeySecurity.Intelligence.IncidentAnalysis.Reconstruction;

/// <summary>
/// Reconstructeur chronologique déterministe s'appuyant sur les preuves de corrélation vérifiables.
/// </summary>
public sealed class DeterministicIncidentReconstructor : IIncidentReconstructor
{
    private static readonly TimeSpan NotableGapThreshold = TimeSpan.FromMinutes(15);
    private readonly IEventCorrelator _correlator;

    public DeterministicIncidentReconstructor(IEventCorrelator? correlator = null)
    {
        _correlator = correlator ?? new HybridEventCorrelator();
    }

    public async Task<IncidentTimeline> ReconstructAsync(
        SecurityIncident incident,
        IReadOnlyCollection<SecurityEvent> events,
        CorrelationResult? correlationResult = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(incident);
        ArgumentNullException.ThrowIfNull(events);
        cancellationToken.ThrowIfCancellationRequested();

        var uniqueEvents = new List<SecurityEvent>();
        var seenIds = new HashSet<Guid>();
        var duplicateCount = 0;

        foreach (var ev in events)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (ev is null)
                throw new ArgumentException("La collection contient un événement null.", nameof(events));

            if (seenIds.Add(ev.EventId))
                uniqueEvents.Add(ev);
            else
                duplicateCount++;
        }

        var incidentEventSet = incident.EventIds.ToHashSet();
        var presentIds = uniqueEvents.Select(e => e.EventId).ToHashSet();
        var missingEventIds = incident.EventIds
            .Where(id => !presentIds.Contains(id))
            .Distinct()
            .ToArray();

        var effectiveCorrelation = correlationResult
            ?? await _correlator.CorrelateAsync(uniqueEvents, cancellationToken);

        var relevantGroups = effectiveCorrelation.Groups
            .Where(g => g.EventIds.Any(incidentEventSet.Contains))
            .ToArray();

        var correlatedContextIds = relevantGroups
            .SelectMany(g => g.EventIds)
            .ToHashSet();

        var relevantEvents = uniqueEvents
            .Where(e => incidentEventSet.Contains(e.EventId) || correlatedContextIds.Contains(e.EventId))
            .OrderBy(e => e.Timestamp)
            .ThenBy(e => e.EventId)
            .ToArray();

        var entries = new List<TimelineEntry>(relevantEvents.Length);
        for (var i = 0; i < relevantEvents.Length; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var ev = relevantEvents[i];

            var matchingGroups = relevantGroups
                .Where(g => g.EventIds.Contains(ev.EventId))
                .ToArray();

            var groupIds = matchingGroups.Select(g => g.GroupId).ToArray();
            var evidenceIds = matchingGroups
                .SelectMany(g => g.Evidence)
                .Where(e => e.RelatedEventIds.Contains(ev.EventId))
                .Select(e => e.EvidenceId)
                .Distinct()
                .ToArray();

            entries.Add(new TimelineEntry(
                Order: i + 1,
                Timestamp: ev.Timestamp,
                EventId: ev.EventId,
                HostId: ev.HostId,
                Source: ev.Source,
                EventType: ev.EventType,
                Summary: ev.Description,
                ProcessId: ev.ProcessId,
                ProcessName: ev.ProcessName,
                FilePath: ev.FilePath,
                Sha256: ev.Sha256,
                CorrelationGroupIds: groupIds,
                RelatedEvidenceIds: evidenceIds,
                IsDirectlyLinkedToIncident: incidentEventSet.Contains(ev.EventId),
                ProcessStartTime: ev.ProcessStartTime));
        }

        var gaps = new List<string>();
        if (duplicateCount > 0)
            gaps.Add($"{duplicateCount} événement(s) en double par EventId ont été dédupliqués lors de la reconstruction.");

        if (missingEventIds.Length > 0)
            gaps.Add($"{missingEventIds.Length} événement(s) référencé(s) par l'incident sont absents de la télémétrie fournie.");

        if (relevantEvents.Any(e => e.ProcessId is > 0 && !e.ProcessStartTime.HasValue))
            gaps.Add("Au moins un événement de processus ne dispose pas de ProcessStartTime, ce qui empêche la corrélation stricte contre la réutilisation de PID.");

        if (relevantEvents.Any(e => e.Source == EventSource.Unknown))
            gaps.Add("La chronologie inclut des événements de source inconnue (EventSource.Unknown).");

        for (var i = 1; i < entries.Count; i++)
        {
            var gap = entries[i].Timestamp - entries[i - 1].Timestamp;
            if (gap > NotableGapThreshold)
            {
                gaps.Add(
                    $"Écart temporel notable de {gap.TotalMinutes:F1} minute(s) entre l'étape {entries[i - 1].Order} et l'étape {entries[i].Order}.");
            }
        }

        if (entries.Count == 0)
            gaps.Add("Aucun événement correspondant n'a permis de construire une chronologie.");

        return new IncidentTimeline(
            IncidentId: incident.IncidentId,
            ReconstructedAt: DateTimeOffset.UtcNow,
            StartTime: entries.Count > 0 ? entries[0].Timestamp : null,
            EndTime: entries.Count > 0 ? entries[^1].Timestamp : null,
            Entries: entries,
            CorrelationGroups: relevantGroups,
            MissingIncidentEventIds: missingEventIds,
            GapsAndUncertainties: gaps);
    }
}
