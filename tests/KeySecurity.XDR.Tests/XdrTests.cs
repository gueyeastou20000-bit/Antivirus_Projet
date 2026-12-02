using KeySecurity.Intelligence.Core.Models;
using KeySecurity.XDR.CrossDomainIncidents;
using KeySecurity.XDR.NetworkAnalysis;
using KeySecurity.XDR.SourceCorrelation;

namespace KeySecurity.XDR.Tests;

public class XdrTests
{
    [Fact]
    public async Task MultiSourceCorrelation_ShouldLinkAllSixDomainsViaSharedArtifactsAndPreserveProvenance()
    {
        var t0 = new DateTimeOffset(2026, 6, 1, 16, 0, 0, TimeSpan.Zero);
        var hash = new string('f', 64);
        var procStart = t0.AddSeconds(-20);
        var path = @"C:\Users\Public\agent_payload.exe";

        var kdi = new SecurityEvent(Guid.NewGuid(), t0, "HOST-XDR", EventSource.Kdi, "Download", "Downloaded archive", FilePath: path, Sha256: hash);
        var ngav = new SecurityEvent(Guid.NewGuid(), t0.AddSeconds(5), "HOST-XDR", EventSource.Ngav, "Scan", "Suspicious binary", FilePath: path, Sha256: hash);
        var sandbox = new SecurityEvent(Guid.NewGuid(), t0.AddSeconds(10), "HOST-XDR", EventSource.Sandbox, "Verdict", "Dynamic behavior flagged", Sha256: hash);
        var edr = new SecurityEvent(Guid.NewGuid(), t0.AddSeconds(15), "HOST-XDR", EventSource.Edr, "ProcessCreate", "Executed binary", ProcessId: 9090, ProcessName: "agent_payload.exe", FilePath: path, Sha256: hash, ProcessStartTime: procStart,
            Properties: new Dictionary<string, string> { ["RemoteIp"] = "93.184.216.34", ["RemotePort"] = "443" });
        var network = new SecurityEvent(Guid.NewGuid(), t0.AddSeconds(20), "HOST-XDR", EventSource.Network, "OutboundTcp", "Connection established",
            Properties: new Dictionary<string, string> { ["RemoteIp"] = "93.184.216.34", ["RemotePort"] = "443" });
        var audit = new SecurityEvent(Guid.NewGuid(), t0.AddSeconds(25), "HOST-XDR", EventSource.SystemAudit, "AuditFinding", "Executable path overly permissive", FilePath: path);

        var engine = new SourceCorrelationEngine();
        var result = await engine.CorrelateMultiSourceAsync([kdi, ngav, sandbox, edr, network, audit]);

        var group = Assert.Single(result.Groups);
        Assert.True(group.IsMultiSource);
        Assert.True(group.HasVerifiableArtifactLink);
        Assert.Equal(6, group.EventIds.Count);
        Assert.Equal(6, group.InvolvedSources.Count);
        Assert.Equal(6, group.ProvenanceNotes.Count);
        Assert.Empty(result.UncorrelatedEventIds);
    }

    [Fact]
    public async Task MultiSourceCorrelation_TemporalProximityAlone_ShouldNotCorrelate()
    {
        var t0 = new DateTimeOffset(2026, 6, 1, 16, 0, 0, TimeSpan.Zero);

        var edr = new SecurityEvent(Guid.NewGuid(), t0, "HOST-XDR", EventSource.Edr, "ProcessCreate", "Normal process", ProcessId: 111, ProcessName: "notepad.exe", ProcessStartTime: t0);
        var ngav = new SecurityEvent(Guid.NewGuid(), t0.AddSeconds(3), "HOST-XDR", EventSource.Ngav, "Scan", "Other file scanned", FilePath: @"C:\Other\doc.txt");
        var net = new SecurityEvent(Guid.NewGuid(), t0.AddSeconds(6), "HOST-XDR", EventSource.Network, "Loopback", "Local traffic",
            Properties: new Dictionary<string, string> { ["RemoteIp"] = "127.0.0.1" });

        var engine = new SourceCorrelationEngine();
        var result = await engine.CorrelateMultiSourceAsync([edr, ngav, net]);

        Assert.Empty(result.Groups);
        Assert.Equal(3, result.UncorrelatedEventIds.Count);
        Assert.Contains(result.FalsePositiveGuardsApplied, g => g.Contains("Proximité temporelle", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task CrossDomainIncidentBuilder_ShouldBuildFromValidatedGroupAndRejectUnverifiedGroup()
    {
        var t0 = new DateTimeOffset(2026, 6, 1, 16, 0, 0, TimeSpan.Zero);
        var hash = new string('9', 64);

        var ev1 = new SecurityEvent(Guid.NewGuid(), t0, "HOST-XDR", EventSource.Kdi, "Download", "Download", Sha256: hash);
        var ev2 = new SecurityEvent(Guid.NewGuid(), t0.AddSeconds(5), "HOST-XDR", EventSource.Ngav, "Detection", "Detection", Sha256: hash);
        var alert = new SecurityAlert(Guid.NewGuid(), t0.AddSeconds(6), "NGAV match", "Desc", AlertSeverity.High, ConfidenceLevel.High, [], [ev2.EventId]);

        var engine = new SourceCorrelationEngine();
        var corr = await engine.CorrelateMultiSourceAsync([ev1, ev2]);
        var builder = new CrossDomainIncidentBuilder();

        var built = builder.BuildFromXdrGroup("Cross-domain hash match", corr.Groups[0], [ev1, ev2], [alert]);

        Assert.Equal(AlertSeverity.High, built.Incident.Severity);
        Assert.Contains(alert.AlertId, built.Incident.AlertIds);
        Assert.Equal(2, built.InvolvedSources.Count);

        var invalidGroup = corr.Groups[0] with { HasVerifiableArtifactLink = false };
        Assert.Throws<InvalidOperationException>(() =>
            builder.BuildFromXdrGroup("Should fail", invalidGroup, [ev1, ev2]));
    }

    [Theory]
    [InlineData("", IpAddressClassification.Invalid)]
    [InlineData("not-an-ip", IpAddressClassification.Invalid)]
    [InlineData("0.0.0.0", IpAddressClassification.Unspecified)]
    [InlineData("::", IpAddressClassification.Unspecified)]
    [InlineData("127.0.0.1", IpAddressClassification.Loopback)]
    [InlineData("::1", IpAddressClassification.Loopback)]
    [InlineData("::ffff:127.0.0.1", IpAddressClassification.Loopback)]
    [InlineData("10.1.2.3", IpAddressClassification.Private)]
    [InlineData("172.16.0.1", IpAddressClassification.Private)]
    [InlineData("192.168.1.50", IpAddressClassification.Private)]
    [InlineData("100.64.1.1", IpAddressClassification.Private)]
    [InlineData("fc00::1", IpAddressClassification.Private)]
    [InlineData("fd12:3456::1", IpAddressClassification.Private)]
    [InlineData("::ffff:192.168.1.1", IpAddressClassification.Private)]
    [InlineData("169.254.169.254", IpAddressClassification.LinkLocal)]
    [InlineData("fe80::1", IpAddressClassification.LinkLocal)]
    [InlineData("224.0.0.1", IpAddressClassification.Multicast)]
    [InlineData("ff02::1", IpAddressClassification.Multicast)]
    [InlineData("192.0.2.10", IpAddressClassification.Documentation)]
    [InlineData("198.51.100.42", IpAddressClassification.Documentation)]
    [InlineData("203.0.113.99", IpAddressClassification.Documentation)]
    [InlineData("2001:db8::1", IpAddressClassification.Documentation)]
    [InlineData("3fff::1", IpAddressClassification.Documentation)]
    [InlineData("192.0.0.1", IpAddressClassification.Reserved)]
    [InlineData("198.18.0.1", IpAddressClassification.Reserved)]
    [InlineData("240.0.0.1", IpAddressClassification.Reserved)]
    [InlineData("255.255.255.255", IpAddressClassification.Reserved)]
    [InlineData("100::1", IpAddressClassification.Reserved)]
    [InlineData("2001::1", IpAddressClassification.Reserved)]
    [InlineData("2001:2::1", IpAddressClassification.Reserved)]
    [InlineData("93.184.216.34", IpAddressClassification.Public)]
    [InlineData("8.8.8.8", IpAddressClassification.Public)]
    [InlineData("2606:4700:4700::1111", IpAddressClassification.Public)]
    [InlineData("::ffff:8.8.8.8", IpAddressClassification.Public)]
    public void NetworkAnalyzer_ShouldClassifyAllIpv4AndIpv6CategoriesAccurately(
        string rawIp,
        IpAddressClassification expected)
    {
        var analyzer = new NetworkEventAnalyzer();
        Assert.Equal(expected, analyzer.ClassifyIpAddress(rawIp));
        Assert.Equal(expected == IpAddressClassification.Public, analyzer.TryNormalizePublicIp(rawIp, out _));
    }

    [Fact]
    public async Task MultiSourceCorrelation_DocumentationAndPrivateIps_ShouldNotBeUsedAsInternetProof()
    {
        var t0 = new DateTimeOffset(2026, 6, 1, 16, 0, 0, TimeSpan.Zero);

        var edrDoc = new SecurityEvent(Guid.NewGuid(), t0, "HOST-XDR", EventSource.Edr, "Net", "Doc IPv4",
            Properties: new Dictionary<string, string> { ["RemoteIp"] = "198.51.100.42" });
        var netDoc = new SecurityEvent(Guid.NewGuid(), t0.AddSeconds(5), "HOST-XDR", EventSource.Network, "Net", "Doc IPv4",
            Properties: new Dictionary<string, string> { ["RemoteIp"] = "198.51.100.42" });

        var edrDocV6 = new SecurityEvent(Guid.NewGuid(), t0.AddSeconds(10), "HOST-XDR", EventSource.Edr, "Net", "Doc IPv6",
            Properties: new Dictionary<string, string> { ["RemoteIp"] = "2001:db8::1" });
        var netDocV6 = new SecurityEvent(Guid.NewGuid(), t0.AddSeconds(15), "HOST-XDR", EventSource.Network, "Net", "Doc IPv6",
            Properties: new Dictionary<string, string> { ["RemoteIp"] = "2001:db8::1" });

        var engine = new SourceCorrelationEngine();
        var result = await engine.CorrelateMultiSourceAsync([edrDoc, netDoc, edrDocV6, netDocV6]);

        Assert.Empty(result.Groups);
        Assert.Equal(4, result.UncorrelatedEventIds.Count);
    }

    [Fact]
    public async Task MultiSourceCorrelation_PublicIpv6SharedIndicator_ShouldCorrelate()
    {
        var t0 = new DateTimeOffset(2026, 6, 1, 16, 0, 0, TimeSpan.Zero);

        var edr = new SecurityEvent(Guid.NewGuid(), t0, "HOST-XDR", EventSource.Edr, "Net", "Public IPv6",
            Properties: new Dictionary<string, string> { ["RemoteIp"] = "2606:4700:4700:0000:0000:0000:0000:1111" });
        var net = new SecurityEvent(Guid.NewGuid(), t0.AddSeconds(10), "HOST-XDR", EventSource.Network, "Net", "Public IPv6",
            Properties: new Dictionary<string, string> { ["RemoteIp"] = "2606:4700:4700::1111" });

        var engine = new SourceCorrelationEngine();
        var result = await engine.CorrelateMultiSourceAsync([edr, net]);

        var group = Assert.Single(result.Groups);
        Assert.Contains(group.Evidence, e => e.Type == CorrelationType.SharedNetworkIndicator);
    }
}
