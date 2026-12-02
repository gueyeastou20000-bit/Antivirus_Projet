using KeySecurity.Intelligence.Core.Abstractions;
using KeySecurity.Intelligence.Core.Models;
using KeySecurity.Intelligence.IncidentAnalysis.Reconstruction;
using KeySecurity.Intelligence.SecurityResearcher;

namespace KeySecurity.Intelligence.Tests;

public class SecurityResearcherAndReconstructionTests
{
    private static SecurityEvent MakeEvent(
        Guid? id = null,
        DateTimeOffset? timestamp = null,
        string hostId = "HOST-01",
        EventSource source = EventSource.Edr,
        string eventType = "ProcessCreate",
        string description = "Observed process event",
        int? processId = null,
        string? processName = null,
        string? filePath = null,
        string? sha256 = null,
        DateTimeOffset? processStartTime = null,
        IReadOnlyDictionary<string, string>? properties = null) =>
        new(
            EventId: id ?? Guid.NewGuid(),
            Timestamp: timestamp ?? new DateTimeOffset(2026, 6, 1, 10, 0, 0, TimeSpan.Zero),
            HostId: hostId,
            Source: source,
            EventType: eventType,
            Description: description,
            ProcessId: processId,
            ProcessName: processName,
            FilePath: filePath,
            Sha256: sha256,
            Properties: properties,
            ProcessStartTime: processStartTime);

    [Fact]
    public async Task Reconstructor_ShouldBuildChronologicalTimelineAndFlagMissingEvents()
    {
        var t0 = new DateTimeOffset(2026, 6, 1, 10, 0, 0, TimeSpan.Zero);
        var e1 = MakeEvent(timestamp: t0.AddMinutes(20), source: EventSource.Edr, eventType: "Exec", description: "Launched binary", processId: 4100, processName: "app.exe");
        var e2 = MakeEvent(timestamp: t0, source: EventSource.Kdi, eventType: "Download", description: "Downloaded binary", filePath: @"C:\Temp\app.exe");
        var missingId = Guid.NewGuid();

        var incident = new SecurityIncident(
            Guid.NewGuid(),
            t0,
            t0.AddMinutes(25),
            "Suspicious binary lifecycle",
            "Test incident",
            IncidentStatus.Open,
            AlertSeverity.Medium,
            [e1.EventId, e2.EventId, missingId],
            []);

        var reconstructor = new DeterministicIncidentReconstructor();
        var timeline = await reconstructor.ReconstructAsync(incident, [e1, e2]);

        Assert.Equal(2, timeline.Entries.Count);
        Assert.Equal(e2.EventId, timeline.Entries[0].EventId);
        Assert.Equal(1, timeline.Entries[0].Order);
        Assert.Equal(e1.EventId, timeline.Entries[1].EventId);
        Assert.Equal(2, timeline.Entries[1].Order);
        Assert.Contains(missingId, timeline.MissingIncidentEventIds);
        Assert.Contains(timeline.GapsAndUncertainties, g => g.Contains("absents", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(timeline.GapsAndUncertainties, g => g.Contains("ProcessStartTime", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Researcher_ShouldSeparateFactsFromHypothesesAndFindConcordantMultiSourceEvidence()
    {
        var t0 = new DateTimeOffset(2026, 6, 1, 10, 0, 0, TimeSpan.Zero);
        var hash = new string('c', 64);
        var procStart = t0.AddMinutes(-1);

        var kdiEvent = MakeEvent(
            timestamp: t0,
            source: EventSource.Kdi,
            eventType: "DownloadAnalyzed",
            description: "Archive extracted executable",
            filePath: @"C:\Users\Test\Downloads\payload.exe",
            sha256: hash);

        var ngavEvent = MakeEvent(
            timestamp: t0.AddSeconds(15),
            source: EventSource.Ngav,
            eventType: "StaticDetection",
            description: "Heuristic match on file",
            filePath: @"c:/users/test/downloads/payload.exe",
            sha256: hash);

        var edrEvent = MakeEvent(
            timestamp: t0.AddSeconds(30),
            source: EventSource.Edr,
            eventType: "ProcessStart",
            description: "Process executed",
            processId: 5000,
            processName: "payload.exe",
            filePath: @"C:\Users\Test\Downloads\payload.exe",
            sha256: hash,
            processStartTime: procStart);

        var incident = new SecurityIncident(
            Guid.NewGuid(),
            t0,
            t0.AddMinutes(1),
            "Multi-source executable activity",
            "Summary",
            IncidentStatus.Open,
            AlertSeverity.High,
            [kdiEvent.EventId, ngavEvent.EventId, edrEvent.EventId],
            [Guid.NewGuid()]);

        var researcher = new BasicSecurityResearcher();
        var report = await researcher.InvestigateAsync(incident, [kdiEvent, ngavEvent, edrEvent]);

        Assert.Equal(ConfidenceLevel.High, report.Confidence);
        Assert.NotNull(report.Timeline);
        Assert.Equal(3, report.Timeline!.Entries.Count);
        Assert.NotEmpty(report.ObservedFacts);
        Assert.NotEmpty(report.Hypotheses);
        Assert.All(report.Hypotheses, h => Assert.False(h.IsConfirmed));
        Assert.NotEmpty(report.ConcordantIndicators);
        Assert.Empty(report.ContradictoryIndicators);
        Assert.Empty(report.AttackMappings);
        Assert.Empty(report.CveReferences);
        Assert.Contains(report.Limitations, l => l.Contains("MITRE ATT&CK", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(report.Limitations, l => l.Contains("CVE", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Researcher_ShouldDetectContradictoryHashAndPidReuseSignals()
    {
        var t0 = new DateTimeOffset(2026, 6, 1, 10, 0, 0, TimeSpan.Zero);
        var hash1 = new string('1', 64);
        var hash2 = new string('2', 64);

        var ev1 = MakeEvent(
            timestamp: t0,
            processId: 2222,
            processName: "updater.exe",
            filePath: @"C:\Tools\app.exe",
            sha256: hash1,
            processStartTime: t0.AddMinutes(-5));

        var ev2 = MakeEvent(
            timestamp: t0.AddMinutes(1),
            processId: 2222,
            processName: "cmd.exe",
            filePath: @"C:\Tools\app.exe",
            sha256: hash2,
            processStartTime: t0);

        var incident = new SecurityIncident(
            Guid.NewGuid(),
            t0,
            t0.AddMinutes(2),
            "Conflicting telemetry",
            "Summary",
            IncidentStatus.Investigating,
            AlertSeverity.High,
            [ev1.EventId, ev2.EventId],
            []);

        var researcher = new BasicSecurityResearcher();
        var report = await researcher.InvestigateAsync(incident, [ev1, ev2]);

        Assert.Contains(report.ContradictoryIndicators, c => c.Contains("SHA-256", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(report.ContradictoryIndicators, c => c.Contains("PID", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(report.Evidence, e => e.Category == "Contradiction");
    }

    [Fact]
    public async Task Researcher_ShouldUseConfiguredCveAndAttackProvidersWhenProvided()
    {
        var t0 = new DateTimeOffset(2026, 6, 1, 10, 0, 0, TimeSpan.Zero);
        var ev = MakeEvent(
            timestamp: t0,
            source: EventSource.SystemAudit,
            eventType: "SoftwareInventory",
            description: "Installed legacy package",
            properties: new Dictionary<string, string>
            {
                ["SoftwareName"] = "LegacyTool",
                ["SoftwareVersion"] = "1.0.0"
            });

        var incident = new SecurityIncident(
            Guid.NewGuid(),
            t0,
            t0,
            "Audit software check",
            "Summary",
            IncidentStatus.Open,
            AlertSeverity.Medium,
            [ev.EventId],
            []);

        var researcher = new BasicSecurityResearcher(
            cveLookup: new StubConfiguredCveLookup(),
            attackMapper: new StubConfiguredAttackMapper());

        var report = await researcher.InvestigateAsync(incident, [ev]);

        Assert.Single(report.CveReferences);
        Assert.Equal("CVE-2026-0001", report.CveReferences[0].CveId);
        Assert.Single(report.AttackMappings);
        Assert.Equal("T1059", report.AttackMappings[0].TechniqueId);
    }

    [Fact]
    public async Task Researcher_MultiSourceEventsWithoutTechnicalCorrelation_ShouldNotHaveHighConfidence()
    {
        var t0 = new DateTimeOffset(2026, 6, 1, 10, 0, 0, TimeSpan.Zero);

        var edrEvent = MakeEvent(
            timestamp: t0,
            hostId: "HOST-01",
            source: EventSource.Edr,
            eventType: "ProcessStart",
            description: "Started utility",
            processId: 1001,
            processName: "tool.exe",
            processStartTime: t0.AddSeconds(-5));

        var ngavEvent = MakeEvent(
            timestamp: t0.AddSeconds(10),
            hostId: "HOST-01",
            source: EventSource.Ngav,
            eventType: "FileScan",
            description: "Scanned unrelated document",
            filePath: @"C:\Docs\readme.txt",
            sha256: new string('a', 64));

        var networkEvent = MakeEvent(
            timestamp: t0.AddSeconds(20),
            hostId: "HOST-01",
            source: EventSource.Network,
            eventType: "DnsQuery",
            description: "Unrelated network event");

        var incident = new SecurityIncident(
            Guid.NewGuid(),
            t0,
            t0.AddSeconds(30),
            "Diverse sources without technical link",
            "Summary",
            IncidentStatus.Open,
            AlertSeverity.High,
            [edrEvent.EventId, ngavEvent.EventId, networkEvent.EventId],
            []);

        var researcher = new BasicSecurityResearcher();
        var report = await researcher.InvestigateAsync(incident, [edrEvent, ngavEvent, networkEvent]);

        Assert.NotEqual(ConfidenceLevel.High, report.Confidence);
        Assert.Equal(ConfidenceLevel.Low, report.Confidence);
        Assert.Equal(3, report.ObservedFacts.Count);
        Assert.NotEmpty(report.Hypotheses);
        Assert.Contains(report.Uncertainties, u => u.Contains("aucune corrélation technique", StringComparison.OrdinalIgnoreCase));
    }

    private sealed class StubConfiguredCveLookup : ICveLookup
    {
        public bool IsConfigured => true;
        public string ProviderName => "TestFeed";

        public Task<CveLookupResult> LookupAsync(CveLookupQuery query, CancellationToken cancellationToken = default) =>
            Task.FromResult(new CveLookupResult(
                true,
                ProviderName,
                [new CveAdvisoryReference("CVE-2026-0001", "Test CVE", "High", ProviderName, query.SoftwareName)]));
    }

    private sealed class StubConfiguredAttackMapper : IAttackMapper
    {
        public bool IsConfigured => true;
        public string ProviderName => "TestAttack";

        public Task<AttackMappingResult> MapAsync(
            IReadOnlyCollection<SecurityEvent> events,
            CorrelationResult? correlationResult = null,
            CancellationToken cancellationToken = default) =>
            Task.FromResult(new AttackMappingResult(
                true,
                ProviderName,
                [new AttackMappingReference("T1059", "Command and Scripting Interpreter", "Execution", ProviderName, events.Select(e => e.EventId).ToArray(), "Matched test rule")]));
    }
}
