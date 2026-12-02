using KeySecurity.Intelligence.Core.Models;
using KeySecurity.Intelligence.SystemAudit;

namespace KeySecurity.Intelligence.Tests;

public class SystemAuditTests
{
    [Fact]
    public async Task UnavailableCollector_ShouldMarkAllCategoriesAsNotCollected()
    {
        var collector = new UnavailableSystemAuditCollector();
        Assert.False(collector.IsAvailable);

        var snapshot = await collector.CollectAsync("host-01");

        Assert.Equal("HOST-01", snapshot.HostId);
        Assert.Equal(Enum.GetValues<SystemAuditCategory>().Length, snapshot.Coverage.Count);
        Assert.All(snapshot.Coverage.Values, c => Assert.Equal(AuditCollectionState.NotCollected, c.State));
    }

    [Fact]
    public async Task Analyzer_ShouldOnlyAuditCollectedCategoriesAndFlagGapsWithoutFabricatingFindings()
    {
        var coverage = new Dictionary<SystemAuditCategory, AuditCategoryCoverage>
        {
            [SystemAuditCategory.OpenPorts] = new(SystemAuditCategory.OpenPorts, AuditCollectionState.Collected, "TestCollector"),
            [SystemAuditCategory.ActiveServices] = new(SystemAuditCategory.ActiveServices, AuditCollectionState.Collected, "TestCollector"),
            [SystemAuditCategory.DangerousConfigurations] = new(SystemAuditCategory.DangerousConfigurations, AuditCollectionState.Collected, "TestCollector"),
            [SystemAuditCategory.Permissions] = new(SystemAuditCategory.Permissions, AuditCollectionState.Collected, "TestCollector"),
            [SystemAuditCategory.VulnerableSoftware] = new(SystemAuditCategory.VulnerableSoftware, AuditCollectionState.Collected, "TestCollector"),
            [SystemAuditCategory.SecuritySettings] = new(SystemAuditCategory.SecuritySettings, AuditCollectionState.NotCollected, null, "Non collecté sur ce poste")
        };

        var snapshot = new SystemAuditSnapshot(
            HostId: "HOST-AUDIT-01",
            CollectedAt: DateTimeOffset.UtcNow,
            Coverage: coverage,
            OpenPorts:
            [
                new OpenPortObservation("TCP", "0.0.0.0", 445, 4, "System", IsListening: true, IsPubliclyExposed: true),
                new OpenPortObservation("TCP", "127.0.0.1", 3389, 100, "rdp", IsListening: true, IsPubliclyExposed: false)
            ],
            ActiveServices:
            [
                new ActiveServiceObservation("CustomSvc", "Custom Service", "Running", "Auto", @"C:\Program Files\Custom App\svc.exe", "LocalSystem", IsSigned: false)
            ],
            Configurations:
            [
                new ConfigurationObservation("SMB", "EnableSMB1", "true", "false", "SMBv1 activé")
            ],
            Permissions:
            [
                new PermissionObservation(@"C:\Program Files\App\config.json", "File", "Everyone", "FullControl", IsOverlyPermissive: true)
            ],
            InstalledSoftware:
            [
                new InstalledSoftwareObservation("SampleClient", "1.2.3", "Vendor")
            ],
            SecuritySettings: null);

        var analyzer = new DeterministicSystemAuditAnalyzer();
        var report = await analyzer.AnalyzeAsync(snapshot);

        Assert.Contains(report.Findings, f => f.Category == SystemAuditCategory.OpenPorts && f.RuleId == "AUDIT-RULE-PORT-001");
        Assert.DoesNotContain(report.Findings, f => f.ObservedValue.Contains("127.0.0.1:3389"));
        Assert.Contains(report.Findings, f => f.Category == SystemAuditCategory.ActiveServices && f.RuleId == "AUDIT-RULE-SVC-001");
        Assert.Contains(report.Findings, f => f.Category == SystemAuditCategory.ActiveServices && f.RuleId == "AUDIT-RULE-SVC-003");
        Assert.Contains(report.Findings, f => f.Category == SystemAuditCategory.DangerousConfigurations);
        Assert.Contains(report.Findings, f => f.Category == SystemAuditCategory.Permissions);

        // SecuritySettings n'a pas été collecté -> aucun finding inventé, écart documenté
        Assert.DoesNotContain(report.Findings, f => f.Category == SystemAuditCategory.SecuritySettings);
        Assert.Contains(report.UncertaintiesAndGaps, g => g.Contains("SecuritySettings", StringComparison.OrdinalIgnoreCase));

        // VulnerableSoftware sans base CVE configurée -> aucun CVE inventé, limitation documentée
        Assert.DoesNotContain(report.Findings, f => f.Category == SystemAuditCategory.VulnerableSoftware);
        Assert.Contains(report.UncertaintiesAndGaps, g => g.Contains("CVE", StringComparison.OrdinalIgnoreCase));

        var auditEvents = report.ToSecurityEvents();
        Assert.Equal(report.Findings.Count, auditEvents.Count);
        Assert.All(auditEvents, e => Assert.Equal(EventSource.SystemAudit, e.Source));
    }
}
