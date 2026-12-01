using KeySecurity.Intelligence.Core.Models;

namespace KeySecurity.EDR.Correlation;

// Basic correlation scaffold: same host + same process within a bounded time window.
// This groups telemetry; it does not by itself declare an attack.
public sealed class EndpointEventCorrelator
{
    public IReadOnlyList<IReadOnlyList<SecurityEvent>> Correlate(
        IEnumerable<SecurityEvent> source,
        TimeSpan window)
    {
        ArgumentNullException.ThrowIfNull(source);
        if (window <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(window));

        var ordered = source.OrderBy(e => e.Timestamp).ToArray();
        var groups = new List<List<SecurityEvent>>();

        foreach (var current in ordered)
        {
            var group = groups.LastOrDefault(g =>
                g[0].HostId == current.HostId &&
                g[0].ProcessId == current.ProcessId &&
                current.Timestamp - g[^1].Timestamp <= window);

            if (group is null)
                groups.Add([current]);
            else
                group.Add(current);
        }

        return groups.Select(g => (IReadOnlyList<SecurityEvent>)g).ToArray();
    }
}
