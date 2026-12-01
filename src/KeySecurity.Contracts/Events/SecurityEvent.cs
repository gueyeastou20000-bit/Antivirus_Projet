using MessagePack;

namespace KeySecurity.Contracts.Events;

[MessagePackObject]
public sealed record SecurityEvent
{
    [Key(0)] public required Guid Id { get; init; }
    [Key(1)] public required DateTimeOffset Timestamp { get; init; }
    [Key(2)] public required EventCategory Category { get; init; }
    [Key(3)] public required EventType Type { get; init; }
    [Key(4)] public required SeverityLevel Severity { get; init; }
    [Key(5)] public required string SourceModule { get; init; }
    [Key(6)] public required string Host { get; init; }
    [Key(7)] public required Actor Actor { get; init; }
    [Key(8)] public required Target Target { get; init; }
    [Key(9)] public required IReadOnlyDictionary<string, string> Metadata { get; init; }
    [Key(10)] public string? CorrelationId { get; init; }
    [Key(11)] public string? RawPayload { get; init; }
}

[MessagePackObject]
public sealed record Actor(
    [property: Key(0)] string ProcessName,
    [property: Key(1)] int Pid,
    [property: Key(2)] string? User,
    [property: Key(3)] string? Hash);

[MessagePackObject]
public sealed record Target(
    [property: Key(0)] string? Path,
    [property: Key(1)] string? Hash,
    [property: Key(2)] string? RemoteAddress,
    [property: Key(3)] int? Port);