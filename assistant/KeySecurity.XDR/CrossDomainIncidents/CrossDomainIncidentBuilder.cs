using KeySecurity.Intelligence.Core.Models;
using KeySecurity.XDR.SourceCorrelation;

namespace KeySecurity.XDR.CrossDomainIncidents;

public sealed record CrossDomainIncidentBuildResult(
    SecurityIncident Incident,
    IReadOnlyList<EventSource> InvolvedSources,
    IReadOnlyList<CorrelationEvidence> SupportingEvidence,
    IReadOnlyList<string> ProvenanceNotes);

/// <summary>
/// Constructeur d'incidents transverses XDR préservant la provenance et les preuves multi-sources.
/// </summary>
public sealed class CrossDomainIncidentBuilder
{
    public SecurityIncident Build(
        string title,
        IEnumerable<SecurityEvent> relatedEvents,
        AlertSeverity severity)
    {
        if (string.IsNullOrWhiteSpace(title))
            throw new ArgumentException("Le titre de l'incident est requis.", nameof(title));
        ArgumentNullException.ThrowIfNull(relatedEvents);

        var events = relatedEvents
            .Where(e => e is not null)
            .DistinctBy(e => e.EventId)
            .OrderBy(e => e.Timestamp)
            .ToArray();

        if (events.Length == 0)
            throw new ArgumentException("At least one event is required.", nameof(relatedEvents));

        var sources = string.Join(", ", events.Select(e => e.Source).Distinct());

        return new SecurityIncident(
            Guid.NewGuid(),
            events[0].Timestamp,
            events[^1].Timestamp,
            title.Trim(),
            $"Cross-source correlation involving: {sources}. Correlation requires analyst validation.",
            IncidentStatus.Open,
            severity,
            events.Select(e => e.EventId).ToArray(),
            []);
    }

    public CrossDomainIncidentBuildResult BuildFromXdrGroup(
        string title,
        XdrCorrelatedGroup group,
        IReadOnlyCollection<SecurityEvent> allEvents,
        IReadOnlyCollection<SecurityAlert>? alerts = null,
        AlertSeverity? requestedSeverity = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(title))
            throw new ArgumentException("Le titre de l'incident est requis.", nameof(title));
        ArgumentNullException.ThrowIfNull(group);
        ArgumentNullException.ThrowIfNull(allEvents);
        cancellationToken.ThrowIfCancellationRequested();

        if (!group.HasVerifiableArtifactLink)
        {
            throw new InvalidOperationException(
                "Impossible de créer un incident XDR sans lien d'artefact technique vérifiable (protection contre les faux positifs temporels).");
        }

        var groupEventSet = group.EventIds.ToHashSet();
        var matchedEvents = allEvents
            .Where(e => e is not null && groupEventSet.Contains(e.EventId))
            .DistinctBy(e => e.EventId)
            .OrderBy(e => e.Timestamp)
            .ToArray();

        if (matchedEvents.Length == 0)
        {
            throw new ArgumentException(
                "Aucun événement correspondant au groupe XDR n'a été trouvé.",
                nameof(allEvents));
        }

        var linkedAlerts = alerts?
            .Where(a => a is not null && a.RelatedEventIds.Any(groupEventSet.Contains))
            .ToArray() ?? Array.Empty<SecurityAlert>();

        var effectiveSeverity = requestedSeverity
            ?? (linkedAlerts.Length > 0
                ? linkedAlerts.Max(a => a.Severity)
                : group.Evidence.Any(e => e.Strength == CorrelationStrength.Strong)
                    ? AlertSeverity.High
                    : AlertSeverity.Medium);

        var sourcesLabel = string.Join(", ", group.InvolvedSources);
        var evidenceLabel = string.Join(", ", group.Evidence.Select(e => e.Type).Distinct());

        var incident = new SecurityIncident(
            IncidentId: Guid.NewGuid(),
            FirstSeen: matchedEvents[0].Timestamp,
            LastSeen: matchedEvents[^1].Timestamp,
            Title: title.Trim(),
            Summary: $"Corrélation XDR ({sourcesLabel}) appuyée par [{evidenceLabel}]. Une corrélation ne constitue pas une preuve autonome d'attaque sans validation.",
            Status: IncidentStatus.Open,
            Severity: effectiveSeverity,
            EventIds: matchedEvents.Select(e => e.EventId).ToArray(),
            AlertIds: linkedAlerts.Select(a => a.AlertId).Distinct().ToArray());

        return new CrossDomainIncidentBuildResult(
            Incident: incident,
            InvolvedSources: group.InvolvedSources,
            SupportingEvidence: group.Evidence,
            ProvenanceNotes: group.ProvenanceNotes);
    }
}
