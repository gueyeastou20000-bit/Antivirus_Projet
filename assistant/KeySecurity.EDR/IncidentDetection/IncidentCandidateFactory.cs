using KeySecurity.Intelligence.Core.Models;

namespace KeySecurity.EDR.IncidentDetection;

public sealed class IncidentCandidateFactory
{
    public SecurityIncident CreateCandidate(
        string title,
        string summary,
        IReadOnlyCollection<SecurityEvent> events,
        AlertSeverity initialSeverity = AlertSeverity.Medium)
    {
        ArgumentNullException.ThrowIfNull(events);

        var ordered = events.OrderBy(e => e.Timestamp).ToArray();
        if (ordered.Length == 0)
            throw new ArgumentException("At least one event is required.", nameof(events));

        return new SecurityIncident(
            Guid.NewGuid(),
            ordered[0].Timestamp,
            ordered[^1].Timestamp,
            title,
            summary,
            IncidentStatus.Open,
            initialSeverity,
            ordered.Select(e => e.EventId).ToArray(),
            []);
    }
}
