using KeySecurity.Intelligence.Core.Models;
using KeySecurity.Intelligence.ExplanationEngine;
using KeySecurity.Intelligence.Integration;
using KeySecurity.Intelligence.SecurityRemediator;
using KeySecurity.Intelligence.SecurityResearcher;

namespace KeySecurity.Intelligence.Tests;

public class SecurityRemediatorAndExplanationTests
{
    [Fact]
    public async Task Remediator_LowConfidence_ShouldOnlyProposeFurtherAnalysis()
    {
        var incident = new SecurityIncident(
            Guid.NewGuid(),
            DateTimeOffset.UtcNow.AddMinutes(-5),
            DateTimeOffset.UtcNow,
            "Unverified incident",
            "Missing events",
            IncidentStatus.Open,
            AlertSeverity.Medium,
            [Guid.NewGuid()],
            []);

        var researcher = new BasicSecurityResearcher();
        var report = await researcher.InvestigateAsync(incident, Array.Empty<SecurityEvent>());
        var remediator = new ProposalOnlyRemediator();

        var proposals = await remediator.CreateProposalsAsync(incident, report);

        var proposal = Assert.Single(proposals);
        Assert.Equal(RemediationActionType.RequestFurtherAnalysis, proposal.ActionType);
        Assert.True(proposal.IsReversible);
        Assert.True(proposal.RequiresUserApproval);
        Assert.True(proposal.RequiresM1PolicyApproval);
    }

    [Fact]
    public async Task Remediator_HighSeverityMultiDomainIncident_ShouldDistinguishReversibleAndIrreversibleActionsWithPriorities()
    {
        var t0 = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var hash = new string('d', 64);
        var procStart = t0.AddSeconds(-30);

        var ev1 = new SecurityEvent(
            Guid.NewGuid(), t0, "HOST-99", EventSource.Ngav, "MaliciousFile",
            "Suspicious file detected", FilePath: @"C:\Users\Public\dropper.exe", Sha256: hash);
        var ev2 = new SecurityEvent(
            Guid.NewGuid(), t0.AddSeconds(5), "HOST-99", EventSource.Edr, "ProcessLaunch",
            "Suspicious process running", ProcessId: 8888, ProcessName: "dropper.exe",
            FilePath: @"C:\Users\Public\dropper.exe", Sha256: hash, ProcessStartTime: procStart);
        var ev3 = new SecurityEvent(
            Guid.NewGuid(), t0.AddSeconds(10), "HOST-99", EventSource.Network, "OutboundConnection",
            "Outbound connection from process", ProcessId: 8888, ProcessName: "dropper.exe",
            Sha256: hash, ProcessStartTime: procStart);

        var incident = new SecurityIncident(
            Guid.NewGuid(), t0, t0.AddSeconds(15),
            "Critical multi-stage activity", "Summary",
            IncidentStatus.Open, AlertSeverity.Critical,
            [ev1.EventId, ev2.EventId, ev3.EventId], []);

        var researcher = new BasicSecurityResearcher();
        var report = await researcher.InvestigateAsync(incident, [ev1, ev2, ev3]);
        var remediator = new ProposalOnlyRemediator();

        var proposals = await remediator.CreateProposalsAsync(incident, report);

        Assert.Contains(proposals, p => p.ActionType == RemediationActionType.RequestQuarantine && p.IsReversible);
        Assert.Contains(proposals, p => p.ActionType == RemediationActionType.RequestProcessTermination && !p.IsReversible && p.Priority == ProposalPriority.Urgent);
        Assert.Contains(proposals, p => p.ActionType == RemediationActionType.RequestNetworkIsolation && p.IsReversible);
        Assert.All(proposals, p =>
        {
            Assert.True(p.RequiresUserApproval);
            Assert.True(p.RequiresM1PolicyApproval);
            Assert.NotEmpty(p.Preconditions);
            Assert.NotEmpty(p.SideEffectsAndRisks);
            Assert.NotEmpty(p.ValidationChecklist);
            Assert.False(string.IsNullOrWhiteSpace(p.ReversibilityDetails));
        });
    }

    [Fact]
    public async Task SubmissionCoordinator_ShouldForwardProposalsToM1PolicyClient()
    {
        var fakeM1 = new RecordingM1PolicyClient();
        var coordinator = new ProposalSubmissionCoordinator(fakeM1);
        var proposal = new RemediationProposal(
            Guid.NewGuid(),
            DateTimeOffset.UtcNow,
            Guid.NewGuid(),
            RemediationActionType.RequestQuarantine,
            ProposalRisk.Moderate,
            @"C:\Temp\sample.exe",
            "Test rationale",
            ["M1 validation"]);

        var records = await coordinator.SubmitProposalsAsync([proposal]);

        Assert.Single(records);
        Assert.Single(fakeM1.Submitted);
        Assert.Equal(proposal.ProposalId, fakeM1.Submitted[0].ProposalId);
    }

    [Fact]
    public async Task Remediator_MissingProcessStartTime_ShouldNotProposeProcessTermination()
    {
        var t0 = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var hash = new string('7', 64);

        var ev1 = new SecurityEvent(
            Guid.NewGuid(), t0, "HOST-77", EventSource.Ngav, "MaliciousFile",
            "Suspicious file", FilePath: @"C:\Temp\evil.exe", Sha256: hash);
        var ev2 = new SecurityEvent(
            Guid.NewGuid(), t0.AddSeconds(5), "HOST-77", EventSource.Edr, "ProcessStart",
            "Process without ProcessStartTime", ProcessId: 3333, ProcessName: "evil.exe",
            FilePath: @"C:\Temp\evil.exe", Sha256: hash, ProcessStartTime: null);

        var incident = new SecurityIncident(
            Guid.NewGuid(), t0, t0.AddSeconds(10),
            "Missing start time incident", "Summary",
            IncidentStatus.Open, AlertSeverity.Critical,
            [ev1.EventId, ev2.EventId], []);

        var report = await new BasicSecurityResearcher().InvestigateAsync(incident, [ev1, ev2]);
        var proposals = await new ProposalOnlyRemediator().CreateProposalsAsync(incident, report);

        Assert.DoesNotContain(proposals, p => p.ActionType == RemediationActionType.RequestProcessTermination);
    }

    [Fact]
    public async Task Remediator_TwoInstancesReusingSamePid_ShouldProduceSeparateProposalsWithFullIdentity()
    {
        var t0 = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var start1 = t0.AddMinutes(-10);
        var start2 = t0.AddMinutes(-1);
        var hash = new string('8', 64);

        var ev1 = new SecurityEvent(
            Guid.NewGuid(), t0, "HOST-88", EventSource.Edr, "ProcessActivity",
            "First PID instance", ProcessId: 4242, ProcessName: "loader.exe",
            FilePath: @"C:\Temp\loader.exe", Sha256: hash, ProcessStartTime: start1);
        var ev2 = new SecurityEvent(
            Guid.NewGuid(), t0.AddSeconds(15), "HOST-88", EventSource.Ngav, "ProcessActivity",
            "Second PID instance reusing PID", ProcessId: 4242, ProcessName: "payload.exe",
            FilePath: @"C:\Temp\loader.exe", Sha256: hash, ProcessStartTime: start2);

        var incident = new SecurityIncident(
            Guid.NewGuid(), t0, t0.AddSeconds(20),
            "PID reuse during high severity incident", "Summary",
            IncidentStatus.Open, AlertSeverity.High,
            [ev1.EventId, ev2.EventId], []);

        var report = await new BasicSecurityResearcher().InvestigateAsync(incident, [ev1, ev2]);
        var proposals = await new ProposalOnlyRemediator().CreateProposalsAsync(incident, report);

        var termProposals = proposals
            .Where(p => p.ActionType == RemediationActionType.RequestProcessTermination)
            .ToArray();

        Assert.Equal(2, termProposals.Length);
        Assert.Contains(termProposals, p =>
            p.Target.Contains("HOST-88", StringComparison.Ordinal) &&
            p.Target.Contains("4242", StringComparison.Ordinal) &&
            p.Target.Contains("loader.exe", StringComparison.Ordinal) &&
            p.Target.Contains(start1.ToUniversalTime().ToString("O"), StringComparison.Ordinal));
        Assert.Contains(termProposals, p =>
            p.Target.Contains("HOST-88", StringComparison.Ordinal) &&
            p.Target.Contains("4242", StringComparison.Ordinal) &&
            p.Target.Contains("payload.exe", StringComparison.Ordinal) &&
            p.Target.Contains(start2.ToUniversalTime().ToString("O"), StringComparison.Ordinal));
    }

    [Fact]
    public async Task ExplanationEngine_ShouldIncludeProvenanceFactsHypothesesAndM1Decision()
    {
        var t0 = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var hash = new string('e', 64);
        var ev1 = new SecurityEvent(Guid.NewGuid(), t0, "HOST-01", EventSource.Kdi, "Download", "Downloaded", Sha256: hash);
        var ev2 = new SecurityEvent(Guid.NewGuid(), t0.AddSeconds(10), "HOST-01", EventSource.Ngav, "Detection", "Detected", Sha256: hash);

        var incident = new SecurityIncident(
            Guid.NewGuid(), t0, t0.AddSeconds(20), "Traceability test", "Summary",
            IncidentStatus.Open, AlertSeverity.High, [ev1.EventId, ev2.EventId], []);

        var report = await new BasicSecurityResearcher().InvestigateAsync(incident, [ev1, ev2]);
        var proposals = await new ProposalOnlyRemediator().CreateProposalsAsync(incident, report);
        var engine = new BasicExplanationEngine();

        var m1Decision = new M1PolicyDecision(
            proposals[0].ProposalId,
            M1DecisionStatus.Approved,
            t0.AddMinutes(1),
            "M1.PolicyEngine",
            "POL-QUAR-01",
            "User approved reversible quarantine");

        var investigationExplanation = engine.ExplainInvestigation(report);
        Assert.Contains("déterministe", investigationExplanation.EngineNature, StringComparison.OrdinalIgnoreCase);
        Assert.Null(investigationExplanation.M1Decision);
        Assert.Equal(2, investigationExplanation.SourceEventIds.Count);
        Assert.NotEmpty(investigationExplanation.ObservedFacts);
        Assert.NotEmpty(investigationExplanation.Hypotheses);
        Assert.All(investigationExplanation.Hypotheses, h => Assert.Contains("Hypothèse", h));

        var proposalExplanation = engine.ExplainProposalDetailed(proposals[0], report, m1Decision);
        Assert.NotNull(proposalExplanation.M1Decision);
        Assert.Equal(M1DecisionStatus.Approved, proposalExplanation.M1Decision!.Status);
        Assert.Contains("M1", engine.ExplainProposal(proposals[0]));
    }

    private sealed class RecordingM1PolicyClient : IM1PolicyClient
    {
        public List<RemediationProposal> Submitted { get; } = new();

        public Task SubmitProposalAsync(RemediationProposal proposal, CancellationToken cancellationToken = default)
        {
            Submitted.Add(proposal);
            return Task.CompletedTask;
        }
    }
}
