using KeySecurity.EDR.Correlation;
using KeySecurity.EDR.EventProcessing;
using KeySecurity.EDR.IncidentDetection;
using KeySecurity.EDR.ProcessMonitoring;
using KeySecurity.Intelligence.Core.Models;

namespace KeySecurity.EDR.Tests;

public class EdrTests
{
    [Fact]
    public async Task UnavailableTelemetryCollector_ShouldExplicitlyReportUnavailable()
    {
        var collector = new UnavailableEndpointTelemetryCollector();
        Assert.False(collector.IsLiveCollectorAvailable);
        Assert.NotEmpty(collector.RequiredWindowsPermissions);

        var batch = await collector.CollectAsync("HOST-01");
        Assert.False(batch.IsCollectorAvailable);
        Assert.Empty(batch.Events);
        Assert.False(string.IsNullOrWhiteSpace(batch.LimitationNote));
    }

    [Fact]
    public void EventProcessor_ShouldNormalizeFieldsDeduplicateAndRejectInvalidEvents()
    {
        var duplicateId = Guid.NewGuid();
        var validTime = new DateTimeOffset(2026, 6, 1, 14, 0, 0, TimeSpan.FromHours(2));
        var hashUpper = new string('A', 64);

        var events = new SecurityEvent[]
        {
            new(Guid.Empty, validTime, "host-1", EventSource.Edr, "Proc", "Empty ID"),
            new(Guid.NewGuid(), validTime, "   ", EventSource.Edr, "Proc", "Empty Host"),
            new(duplicateId, validTime, " host-1 ", EventSource.Edr, " ProcessCreate ", " Desc ",
                ProcessId: 400, ProcessName: " powershell.exe ", FilePath: " c:/temp/test.ps1 ",
                Sha256: hashUpper,
                Properties: new Dictionary<string, string> { ["ParentProcessId"] = "120" },
                ProcessStartTime: validTime.AddSeconds(-5)),
            new(duplicateId, validTime, "host-1", EventSource.Edr, "ProcessCreate", "Duplicate")
        };

        var processor = new SecurityEventProcessor();
        var result = processor.Process(events);

        Assert.Single(result.NormalizedEvents);
        Assert.Equal(2, result.RejectedEvents.Count);
        Assert.Equal(1, result.DuplicateEventCount);

        var normalized = result.NormalizedEvents[0];
        Assert.Equal("HOST-1", normalized.HostId);
        Assert.Equal(TimeSpan.Zero, normalized.Timestamp.Offset);
        Assert.Equal(@"c:\temp\test.ps1", normalized.FilePath);
        Assert.Equal(hashUpper.ToLowerInvariant(), normalized.Sha256);

        var summary = Assert.Single(result.ProcessSummaries);
        Assert.Equal(400, summary.ProcessId);
        Assert.Equal(120, summary.ParentProcessId);
        Assert.True(summary.HasVerifiedStartTime);
    }

    [Fact]
    public void EndpointEventCorrelator_ShouldNotCorrelateMissingPidOrMissingProcessStartTime()
    {
        var t0 = DateTimeOffset.UtcNow;
        var correlator = new EndpointEventCorrelator();

        var noPid1 = new SecurityEvent(Guid.NewGuid(), t0, "HOST-01", EventSource.Edr, "File", "A");
        var noPid2 = new SecurityEvent(Guid.NewGuid(), t0.AddSeconds(5), "HOST-01", EventSource.Edr, "File", "B");

        var groups = correlator.Correlate([noPid1, noPid2], TimeSpan.FromMinutes(5));
        Assert.Empty(groups);

        var noStart1 = new SecurityEvent(Guid.NewGuid(), t0, "HOST-01", EventSource.Edr, "Proc", "A", ProcessId: 500, ProcessName: "app.exe");
        var noStart2 = new SecurityEvent(Guid.NewGuid(), t0.AddSeconds(5), "HOST-01", EventSource.Edr, "Proc", "B", ProcessId: 500, ProcessName: "app.exe");

        var groupsNoStart = correlator.Correlate([noStart1, noStart2], TimeSpan.FromMinutes(5));
        Assert.Empty(groupsNoStart);
    }

    [Fact]
    public async Task EdrPipeline_ShouldCorrelateEventsWithAlertsAndProduceIncidentCandidates()
    {
        var t0 = new DateTimeOffset(2026, 6, 1, 15, 0, 0, TimeSpan.Zero);
        var procStart = t0.AddMinutes(-1);

        var ev1 = new SecurityEvent(
            Guid.NewGuid(), t0, "host-edr", EventSource.Edr, "ProcessStart", "Started script host",
            ProcessId: 777, ProcessName: "wscript.exe", ProcessStartTime: procStart);
        var ev2 = new SecurityEvent(
            Guid.NewGuid(), t0.AddSeconds(20), "HOST-EDR", EventSource.Edr, "FileWrite", "Dropped file",
            ProcessId: 777, ProcessName: "wscript.exe", FilePath: @"C:\Temp\drop.bin", ProcessStartTime: procStart);

        var alert = new SecurityAlert(
            Guid.NewGuid(), t0.AddSeconds(25), "Suspicious script activity", "Rule triggered",
            AlertSeverity.High, ConfidenceLevel.Moderate, [], [ev1.EventId, ev2.EventId]);

        var pipeline = new EdrAnalysisPipeline();
        var result = await pipeline.ProcessAsync([ev1, ev2], [alert]);

        Assert.Equal(2, result.Normalization.NormalizedEvents.Count);
        Assert.Single(result.Correlation.EventCorrelation.Groups);
        Assert.Single(result.Correlation.AlertLinks);

        var incident = Assert.Single(result.IncidentCandidates);
        Assert.Equal(AlertSeverity.High, incident.Severity);
        Assert.Contains(alert.AlertId, incident.AlertIds);
        Assert.Equal(2, incident.EventIds.Count);
    }

    [Fact]
    public async Task EdrPipeline_CancelledToken_ShouldThrow()
    {
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        var pipeline = new EdrAnalysisPipeline();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            pipeline.ProcessAsync(Array.Empty<SecurityEvent>(), cancellationToken: cts.Token));
    }

    [Fact]
    public void EndpointEventCorrelator_ChainedEventsWithinSlidingWindow_ShouldFormSingleGroup()
    {
        var t0 = new DateTimeOffset(2026, 6, 1, 15, 0, 0, TimeSpan.Zero);
        var procStart = t0.AddMinutes(-2);
        var correlator = new EndpointEventCorrelator();

        var e1 = new SecurityEvent(Guid.NewGuid(), t0, "HOST-01", EventSource.Edr, "Proc", "Step 1", ProcessId: 1200, ProcessName: "app.exe", ProcessStartTime: procStart);
        var e2 = new SecurityEvent(Guid.NewGuid(), t0.AddMinutes(4), "HOST-01", EventSource.Edr, "Proc", "Step 2", ProcessId: 1200, ProcessName: "app.exe", ProcessStartTime: procStart);
        var e3 = new SecurityEvent(Guid.NewGuid(), t0.AddMinutes(8), "HOST-01", EventSource.Edr, "Proc", "Step 3", ProcessId: 1200, ProcessName: "app.exe", ProcessStartTime: procStart);

        var groups = correlator.Correlate([e1, e2, e3], TimeSpan.FromMinutes(5));

        var group = Assert.Single(groups);
        Assert.Equal(3, group.Count);
    }

    [Fact]
    public void EndpointEventCorrelator_GapExceedingWindowAndPidReuse_ShouldSplitGroups()
    {
        var t0 = new DateTimeOffset(2026, 6, 1, 15, 0, 0, TimeSpan.Zero);
        var start1 = t0.AddMinutes(-10);
        var start2 = t0.AddMinutes(1);
        var correlator = new EndpointEventCorrelator();

        var e1 = new SecurityEvent(Guid.NewGuid(), t0, "HOST-01", EventSource.Edr, "Proc", "First", ProcessId: 1200, ProcessName: "app.exe", ProcessStartTime: start1);
        var other = new SecurityEvent(Guid.NewGuid(), t0.AddMinutes(1), "HOST-01", EventSource.Edr, "Proc", "Other", ProcessId: 2200, ProcessName: "other.exe", ProcessStartTime: start1);
        var e2 = new SecurityEvent(Guid.NewGuid(), t0.AddMinutes(2), "HOST-01", EventSource.Edr, "Proc", "Second", ProcessId: 1200, ProcessName: "app.exe", ProcessStartTime: start1);
        var reusedPid = new SecurityEvent(Guid.NewGuid(), t0.AddMinutes(3), "HOST-01", EventSource.Edr, "Proc", "Reused PID", ProcessId: 1200, ProcessName: "app.exe", ProcessStartTime: start2);
        var distant = new SecurityEvent(Guid.NewGuid(), t0.AddMinutes(10), "HOST-01", EventSource.Edr, "Proc", "Distant", ProcessId: 1200, ProcessName: "app.exe", ProcessStartTime: start1);

        var groups = correlator.Correlate([e1, other, e2, reusedPid, distant], TimeSpan.FromMinutes(5));

        Assert.Equal(4, groups.Count);
        Assert.Contains(groups, g => g.Count == 2 && g.Any(e => e.EventId == e1.EventId) && g.Any(e => e.EventId == e2.EventId));
        Assert.Contains(groups, g => g.Count == 1 && g[0].EventId == reusedPid.EventId);
        Assert.Contains(groups, g => g.Count == 1 && g[0].EventId == distant.EventId);
    }
}
