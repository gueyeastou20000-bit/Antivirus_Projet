using KeySecurity.Intelligence.Core.Models;

namespace KeySecurity.EDR.EventProcessing;

public sealed class SecurityEventProcessor
{
    public IReadOnlyList<SecurityEvent> Normalize(IEnumerable<SecurityEvent> incoming)
    {
        ArgumentNullException.ThrowIfNull(incoming);

        return incoming
            .Where(e => e.EventId != Guid.Empty && !string.IsNullOrWhiteSpace(e.HostId))
            .OrderBy(e => e.Timestamp)
            .ToArray();
    }
}
