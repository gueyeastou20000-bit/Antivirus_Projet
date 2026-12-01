using KeySecurity.Intelligence.Core.Models;

namespace KeySecurity.XDR.CrossDomainIncidents;

public sealed class CrossDomainIncidentBuilder
{
    public SecurityIncident Build(
        string title,
        IEnumerable<SecurityEvent> relatedEvents,
        AlertSeverity severity)
    {
        ArgumentNullException.ThrowIfNull(relatedEvents);
        var events = relatedEvents.OrderBy(e => e.Timestamp).ToArray();

        if (events.Length == 0)
            throw new ArgumentException("At least one event is required.", nameof(relatedEvents));

        var sources = string.Join(", ", events.Select(e => e.Source).Distinct());

        return new SecurityIncident(
            Guid.NewGuid(),
            events[0].Timestamp,
            events[^1].Timestamp,
            title,
            $"Cross-source correlation involving: {sources}. Correlation requires analyst validation.",
            IncidentStatus.Open,
            severity,
            events.Select(e => e.EventId).ToArray(),
            []);
    }
}
