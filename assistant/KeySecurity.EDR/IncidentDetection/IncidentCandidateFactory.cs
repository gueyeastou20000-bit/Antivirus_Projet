using KeySecurity.Intelligence.Core.Models;

namespace KeySecurity.EDR.IncidentDetection;

/// <summary>
/// Fabrique déterministe de candidats d'incidents à partir d'événements normalisés et corrélés.
/// </summary>
public sealed class IncidentCandidateFactory
{
    public SecurityIncident CreateCandidate(
        string title,
        string summary,
        IReadOnlyCollection<SecurityEvent> events,
        AlertSeverity initialSeverity = AlertSeverity.Medium)
    {
        return CreateCandidate(title, summary, events, alerts: null, initialSeverity);
    }

    public SecurityIncident CreateCandidate(
        string title,
        string summary,
        IReadOnlyCollection<SecurityEvent> events,
        IReadOnlyCollection<SecurityAlert>? alerts,
        AlertSeverity initialSeverity = AlertSeverity.Medium,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(title))
            throw new ArgumentException("Le titre de l'incident est requis.", nameof(title));
        if (string.IsNullOrWhiteSpace(summary))
            throw new ArgumentException("Le résumé de l'incident est requis.", nameof(summary));
        ArgumentNullException.ThrowIfNull(events);
        cancellationToken.ThrowIfCancellationRequested();

        var ordered = events
            .Where(e => e is not null)
            .DistinctBy(e => e.EventId)
            .OrderBy(e => e.Timestamp)
            .ToArray();

        if (ordered.Length == 0)
            throw new ArgumentException("At least one event is required.", nameof(events));

        var eventSet = ordered.Select(e => e.EventId).ToHashSet();
        var linkedAlertIds = alerts?
            .Where(a => a is not null && a.RelatedEventIds.Any(eventSet.Contains))
            .Select(a => a.AlertId)
            .Distinct()
            .ToArray() ?? Array.Empty<Guid>();

        return new SecurityIncident(
            IncidentId: Guid.NewGuid(),
            FirstSeen: ordered[0].Timestamp,
            LastSeen: ordered[^1].Timestamp,
            Title: title.Trim(),
            Summary: summary.Trim(),
            Status: IncidentStatus.Open,
            Severity: initialSeverity,
            EventIds: ordered.Select(e => e.EventId).ToArray(),
            AlertIds: linkedAlertIds);
    }

    public SecurityIncident CreateFromCorrelation(
        string title,
        CorrelatedEventGroup group,
        IReadOnlyCollection<SecurityEvent> normalizedEvents,
        IReadOnlyCollection<SecurityAlert>? alerts = null,
        AlertSeverity? overrideSeverity = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(group);
        ArgumentNullException.ThrowIfNull(normalizedEvents);
        cancellationToken.ThrowIfCancellationRequested();

        var groupEventSet = group.EventIds.ToHashSet();
        var groupEvents = normalizedEvents
            .Where(e => e is not null && groupEventSet.Contains(e.EventId))
            .OrderBy(e => e.Timestamp)
            .ToArray();

        if (groupEvents.Length == 0)
        {
            throw new ArgumentException(
                "Aucun événement correspondant au groupe de corrélation n'a été trouvé.",
                nameof(normalizedEvents));
        }

        var linkedAlerts = alerts?
            .Where(a => a is not null && a.RelatedEventIds.Any(groupEventSet.Contains))
            .ToArray() ?? Array.Empty<SecurityAlert>();

        var effectiveSeverity = overrideSeverity
            ?? (linkedAlerts.Length > 0 ? linkedAlerts.Max(a => a.Severity) : AlertSeverity.Medium);

        var evidenceTypes = string.Join(", ", group.Evidence.Select(e => e.Type).Distinct());
        var summary =
            $"Incident candidat EDR issu du groupe {group.GroupId} ({groupEvents.Length} événement(s), indices : {evidenceTypes}). " +
            "Validation analytique requise.";

        return CreateCandidate(
            title,
            summary,
            groupEvents,
            linkedAlerts,
            effectiveSeverity,
            cancellationToken);
    }
}
