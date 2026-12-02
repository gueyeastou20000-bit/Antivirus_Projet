namespace KeySecurity.Intelligence.Core.Models;

public enum EventSource
{
    Edr,
    Ngav,
    Sandbox,
    Kdi,
    Network,
    SystemAudit,
    Unknown
}

public sealed record SecurityEvent(
    Guid EventId,
    DateTimeOffset Timestamp,
    string HostId,
    EventSource Source,
    string EventType,
    string Description,
    int? ProcessId = null,
    string? ProcessName = null,
    string? FilePath = null,
    string? Sha256 = null,
    IReadOnlyDictionary<string, string>? Properties = null,
    DateTimeOffset? ProcessStartTime = null);
