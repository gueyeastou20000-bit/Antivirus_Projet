using KeySecurity.Intelligence.Core.Models;

namespace KeySecurity.XDR.SourceCorrelation;

// Cross-source grouping for investigation. Correlation is not proof of causation.
public sealed class SourceCorrelationEngine
{
    public IReadOnlyList<SecurityEvent> GetRelatedEvents(
        IEnumerable<SecurityEvent> events,
        string hostId,
        DateTimeOffset from,
        DateTimeOffset to)
    {
        ArgumentNullException.ThrowIfNull(events);
        if (to < from) throw new ArgumentException("The end time must be after the start time.");

        return events
            .Where(e => e.HostId == hostId && e.Timestamp >= from && e.Timestamp <= to)
            .OrderBy(e => e.Timestamp)
            .ToArray();
    }
}
