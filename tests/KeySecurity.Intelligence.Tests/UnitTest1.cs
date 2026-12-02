
using KeySecurity.Intelligence.Core.Models;
using KeySecurity.Intelligence.SecurityResearcher.EventAnalysis;

namespace KeySecurity.Intelligence.Tests;

public class HybridEventCorrelatorTests
{
    private readonly HybridEventCorrelator _correlator = new();

    private static SecurityEvent CreateEvent(
        string hostId = "HOST-01",
        int? processId = null,
        string? processName = null,
        string? filePath = null,
        string? sha256 = null,
        DateTimeOffset? timestamp = null,
        DateTimeOffset? processStartTime = null,
        bool omitProcessStartTime = false)
        {
            var defaultProcessStartTime =
                new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

            return new SecurityEvent(
                EventId: Guid.NewGuid(),
                Timestamp: timestamp ?? DateTimeOffset.UtcNow,
                HostId: hostId,
                Source: EventSource.Edr,
                EventType: "TestEvent",
                Description: "Synthetic test event",
                ProcessId: processId,
                ProcessName: processName,
                FilePath: filePath,
                Sha256: sha256,
                ProcessStartTime: omitProcessStartTime
                    ? null
                    : processStartTime ?? defaultProcessStartTime);
        }

    [Fact]
    public async Task SameSha256_ShouldCreateCorrelationGroup()
    {
        var hash = new string('A', 64);

        var first = CreateEvent(sha256: hash);
        var second = CreateEvent(sha256: hash);

        var result = await _correlator.CorrelateAsync(
            new[] { first, second });

        Assert.Contains(result.Groups, group =>
            group.Evidence.Any(e =>
                e.Type == CorrelationType.SameFileHash));

        Assert.Empty(result.UncorrelatedEventIds);
    }

    [Fact]
    public async Task SameFilePath_ShouldCreateCorrelationGroup()
    {
        var first = CreateEvent(filePath: @"C:\Downloads\app.exe");
        var second = CreateEvent(filePath: @"c:/downloads/app.exe");

        var result = await _correlator.CorrelateAsync(
            new[] { first, second });

        Assert.Contains(result.Groups, group =>
            group.Evidence.Any(e =>
                e.Type == CorrelationType.SameFilePath));
    }

    [Fact]
    public async Task SameProcessAndHost_ShouldCreateCorrelationGroup()
    {
        var first = CreateEvent(hostId: "HOST-01", processId: 1200);
        var second = CreateEvent(hostId: "HOST-01", processId: 1200);

        var result = await _correlator.CorrelateAsync(
            new[] { first, second });

        Assert.Contains(result.Groups, group =>
            group.Evidence.Any(e =>
                e.Type == CorrelationType.SameProcess));
    }

    [Fact]
    public async Task SameProcessIdOnDifferentHosts_ShouldNotCorrelate()
    {
        var first = CreateEvent(hostId: "HOST-01", processId: 1200);
        var second = CreateEvent(hostId: "HOST-02", processId: 1200);

        var result = await _correlator.CorrelateAsync(
            new[] { first, second });

        Assert.DoesNotContain(result.Groups, group =>
            group.Evidence.Any(e =>
                e.Type == CorrelationType.SameProcess));

        Assert.Equal(2, result.UncorrelatedEventIds.Count);
    }

    [Fact]
    public async Task OneEvent_ShouldBeAllowedInMultipleGroups()
    {
        var hash = new string('B', 64);

        var first = CreateEvent(
            processId: 1500,
            filePath: @"C:\Downloads\app.exe",
            sha256: hash);

        var second = CreateEvent(
            processId: 1500,
            filePath: @"C:\Downloads\app.exe",
            sha256: hash);

        var result = await _correlator.CorrelateAsync(
            new[] { first, second });

        var groupsContainingFirst = result.Groups
            .Where(group => group.EventIds.Contains(first.EventId))
            .ToArray();

        Assert.True(groupsContainingFirst.Length >= 2);

        Assert.Contains(groupsContainingFirst, group =>
            group.Evidence.Any(e =>
                e.Type == CorrelationType.SameFileHash));

        Assert.Contains(groupsContainingFirst, group =>
            group.Evidence.Any(e =>
                e.Type == CorrelationType.SameFilePath));
    }

    [Fact]
    public async Task IsolatedEvent_ShouldBeUncorrelated()
    {
        var isolated = CreateEvent(processId: 900);

        var result = await _correlator.CorrelateAsync(
            new[] { isolated });

        Assert.Empty(result.Groups);
        Assert.Contains(isolated.EventId, result.UncorrelatedEventIds);
    }
    [Fact]
    public async Task SamePidOutsideTimeWindow_ShouldNotCorrelate()
    {
        var start = DateTimeOffset.UtcNow;

        var first = CreateEvent(
            processId: 1200,
            processName: "app.exe",
            timestamp: start);

        var second = CreateEvent(
            processId: 1200,
            processName: "app.exe",
            timestamp: start.AddMinutes(10));

        var result = await _correlator.CorrelateAsync(
            new[] { first, second });

        Assert.DoesNotContain(result.Groups, group =>
            group.Evidence.Any(e =>
                e.Type == CorrelationType.SameProcess));
    }

    [Fact]
    public async Task SamePidWithDifferentProcessNames_ShouldNotCorrelate()
    {
        var first = CreateEvent(
            processId: 1200,
            processName: "app.exe");

        var second = CreateEvent(
            processId: 1200,
            processName: "other.exe");

        var result = await _correlator.CorrelateAsync(
            new[] { first, second });

        Assert.DoesNotContain(result.Groups, group =>
            group.Evidence.Any(e =>
                e.Type == CorrelationType.SameProcess));
    }

    [Fact]
    public async Task InvalidSha256_ShouldNotCreateHashCorrelation()
    {
        var first = CreateEvent(sha256: "NOT-A-VALID-HASH");
        var second = CreateEvent(sha256: "NOT-A-VALID-HASH");

        var result = await _correlator.CorrelateAsync(
            new[] { first, second });

        Assert.DoesNotContain(result.Groups, group =>
            group.Evidence.Any(e =>
                e.Type == CorrelationType.SameFileHash));
    }

    [Fact]
    public async Task ProcessCorrelationWindow_ShouldBeConfigurable()
    {
        var correlator = new HybridEventCorrelator(
            TimeSpan.FromMinutes(15));

        var start = DateTimeOffset.UtcNow;

        var first = CreateEvent(
            processId: 1200,
            processName: "app.exe",
            timestamp: start);

        var second = CreateEvent(
            processId: 1200,
            processName: "app.exe",
            timestamp: start.AddMinutes(10));

        var result = await correlator.CorrelateAsync(
            new[] { first, second });

        Assert.Contains(result.Groups, group =>
            group.Evidence.Any(e =>
                e.Type == CorrelationType.SameProcess));
    }
    [Fact]
    public async Task EmptyCollection_ShouldReturnEmptyResult()
    {
        var result = await _correlator.CorrelateAsync(
            Array.Empty<SecurityEvent>());

        Assert.Empty(result.Groups);
        Assert.Empty(result.UncorrelatedEventIds);
    }
    [Fact]
    public async Task DuplicateEventIds_ShouldThrowArgumentException()
    {
        var first = CreateEvent();

        var second = CreateEvent() with
        {
            EventId = first.EventId
        };

        await Assert.ThrowsAsync<ArgumentException>(() =>
            _correlator.CorrelateAsync(
                new[] { first, second }));
    }
    [Fact]
    public async Task CancelledToken_ShouldThrowOperationCanceledException()
    {
        using var cancellation = new CancellationTokenSource();

        cancellation.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            _correlator.CorrelateAsync(
                new[] { CreateEvent() },
                cancellation.Token));
    }
    [Fact]
    public async Task PairwiseCorrelation_ShouldConnectChainedEvents()
    {
        var start = DateTimeOffset.UtcNow;

        var first = CreateEvent(
            processId: 1200,
            processName: "sample.exe",
            timestamp: start);

        var second = CreateEvent(
            processId: 1200,
            processName: "sample.exe",
            timestamp: start.AddMinutes(4));

        var third = CreateEvent(
            processId: 1200,
            processName: "sample.exe",
            timestamp: start.AddMinutes(8));

        var result = await _correlator.CorrelateAsync(
            new[] { first, second, third });

        var group = Assert.Single(result.Groups);

        Assert.Equal(3, group.EventIds.Count);
        Assert.Contains(first.EventId, group.EventIds);
        Assert.Contains(second.EventId, group.EventIds);
        Assert.Contains(third.EventId, group.EventIds);

        Assert.Equal(2, group.Evidence.Count);

        Assert.Contains(group.Evidence, evidence =>
            evidence.RelatedEventIds.Count == 2 &&
            evidence.RelatedEventIds.Contains(first.EventId) &&
            evidence.RelatedEventIds.Contains(second.EventId));

        Assert.Contains(group.Evidence, evidence =>
            evidence.RelatedEventIds.Count == 2 &&
            evidence.RelatedEventIds.Contains(second.EventId) &&
            evidence.RelatedEventIds.Contains(third.EventId));
    }
    [Fact]
    public async Task PairwiseCorrelation_ShouldRejectEventsOutsideWindow()
    {
        var start = DateTimeOffset.UtcNow;

        var first = CreateEvent(
            processId: 1200,
            processName: "sample.exe",
            timestamp: start);

        var second = CreateEvent(
            processId: 1200,
            processName: "sample.exe",
            timestamp: start.AddMinutes(6));

        var result = await _correlator.CorrelateAsync(
            new[] { first, second });

        Assert.Empty(result.Groups);

        Assert.Contains(first.EventId, result.UncorrelatedEventIds);
        Assert.Contains(second.EventId, result.UncorrelatedEventIds);
    }
    [Fact]
    public async Task PairwiseCorrelation_ShouldKeepUnrelatedEventsSeparate()
    {
        var start = DateTimeOffset.UtcNow;

        var first = CreateEvent(
            processId: 1200,
            processName: "sample.exe",
            timestamp: start);

        var second = CreateEvent(
            processId: 1200,
            processName: "sample.exe",
            timestamp: start.AddMinutes(4));

        var third = CreateEvent(
            processId: 1200,
            processName: "sample.exe",
            timestamp: start.AddMinutes(8));

        var distant = CreateEvent(
            processId: 1200,
            processName: "sample.exe",
            timestamp: start.AddMinutes(20));

        var result = await _correlator.CorrelateAsync(
            new[] { first, second, third, distant });

        var group = Assert.Single(result.Groups);

        Assert.Equal(3, group.EventIds.Count);

        Assert.Contains(first.EventId, group.EventIds);
        Assert.Contains(second.EventId, group.EventIds);
        Assert.Contains(third.EventId, group.EventIds);

        Assert.DoesNotContain(distant.EventId, group.EventIds);
        Assert.Contains(distant.EventId, result.UncorrelatedEventIds);
    }
    [Fact]
    public async Task SameProcessStartTime_ShouldAllowCorrelation()
    {
        var start = DateTimeOffset.UtcNow;
        var processStart = start.AddMinutes(-10);

        var first = CreateEvent(
            processId: 1200,
            processName: "sample.exe",
            timestamp: start,
            processStartTime: processStart);

        var second = CreateEvent(
            processId: 1200,
            processName: "sample.exe",
            timestamp: start.AddMinutes(2),
            processStartTime: processStart);

        var result = await _correlator.CorrelateAsync(
            new[] { first, second });

        var group = Assert.Single(result.Groups);

        Assert.Equal(2, group.EventIds.Count);
    }
    [Fact]
    public async Task DifferentProcessStartTimes_ShouldNotCorrelate()
    {
        var start = DateTimeOffset.UtcNow;

        var first = CreateEvent(
            processId: 1200,
            processName: "sample.exe",
            timestamp: start,
            processStartTime: start.AddMinutes(-10));

        var second = CreateEvent(
            processId: 1200,
            processName: "sample.exe",
            timestamp: start.AddMinutes(2),
            processStartTime: start.AddMinutes(1));

        var result = await _correlator.CorrelateAsync(
            new[] { first, second });

        Assert.Empty(result.Groups);
        Assert.Equal(2, result.UncorrelatedEventIds.Count);
    }
    [Fact]
    public async Task MissingProcessStartTime_ShouldNotCorrelateByProcess()
    {
        var start = DateTimeOffset.UtcNow;

        var first = CreateEvent(
            processId: 1200,
            processName: "sample.exe",
            timestamp: start,
            omitProcessStartTime: true);

        var second = CreateEvent(
            processId: 1200,
            processName: "sample.exe",
            timestamp: start.AddMinutes(2),
            omitProcessStartTime: true);

        var result = await _correlator.CorrelateAsync(
            new[] { first, second });

        Assert.Empty(result.Groups);
        Assert.Equal(2, result.UncorrelatedEventIds.Count);
    }
}
