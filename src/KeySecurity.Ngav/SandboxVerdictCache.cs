using System.Collections.Concurrent;

namespace KeySecurity.Ngav;

public enum SandboxVerdictKind
{
    Benign,
    Suspicious,
    Malicious
}

/// <summary>Projection du résultat M3 consommée par NGAV, indexée par SHA-256.</summary>
public sealed record NgavSandboxVerdict(string Sha256, SandboxVerdictKind Verdict, double Confidence, DateTimeOffset ObservedAt);

/// <summary>Cache borné dans le temps des verdicts M3, sans dépendance sur le projet Sandbox.</summary>
public sealed class SandboxVerdictCache
{
    private readonly ConcurrentDictionary<string, NgavSandboxVerdict> _verdicts = new(StringComparer.OrdinalIgnoreCase);
    private readonly TimeSpan _timeToLive;
    private readonly Func<DateTimeOffset> _utcNow;

    public SandboxVerdictCache(TimeSpan? timeToLive = null, Func<DateTimeOffset>? utcNow = null)
    {
        _timeToLive = timeToLive ?? TimeSpan.FromHours(24);
        if (_timeToLive <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(timeToLive));
        _utcNow = utcNow ?? (() => DateTimeOffset.UtcNow);
    }

    public void Store(NgavSandboxVerdict verdict)
    {
        ArgumentNullException.ThrowIfNull(verdict);
        if (!IsSha256(verdict.Sha256))
            throw new ArgumentException("A sandbox verdict must contain a 64-character SHA-256 hash.", nameof(verdict));
        if (!Enum.IsDefined(verdict.Verdict))
            throw new ArgumentOutOfRangeException(nameof(verdict), "The sandbox verdict kind is not supported.");
        if (!double.IsFinite(verdict.Confidence) || verdict.Confidence is < 0 or > 1)
            throw new ArgumentOutOfRangeException(nameof(verdict), "Confidence must be between 0 and 1.");
        _verdicts[verdict.Sha256] = verdict;
    }

    public bool TryGet(string sha256, out NgavSandboxVerdict? verdict)
    {
        if (!IsSha256(sha256))
        {
            verdict = null;
            return false;
        }

        if (!_verdicts.TryGetValue(sha256, out verdict))
            return false;
        if (_utcNow() - verdict.ObservedAt <= _timeToLive)
            return true;

        _verdicts.TryRemove(sha256, out _);
        verdict = null;
        return false;
    }

    public DetectionSignal? ToSignal(string sha256)
    {
        if (!TryGet(sha256, out var verdict) || verdict is null)
            return null;

        var (name, weight) = verdict.Verdict switch
        {
            SandboxVerdictKind.Malicious => ("sandbox_verdict_malicious", verdict.Confidence),
            SandboxVerdictKind.Suspicious => ("sandbox_verdict_suspicious", Math.Max(0.5, verdict.Confidence)),
            _ => ("sandbox_verdict_benign", 0.0)
        };
        return new DetectionSignal(name, weight, "sandbox", $"{verdict.Sha256};confidence={verdict.Confidence:F2}");
    }

    public static bool IsSha256(string? value) => value is { Length: 64 } && value.All(Uri.IsHexDigit);
}
