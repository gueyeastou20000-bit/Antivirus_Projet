using KeySecurity.Intelligence.Core.Models;

namespace KeySecurity.Intelligence.SystemAudit;

public enum SystemAuditCategory
{
    OpenPorts,
    ActiveServices,
    DangerousConfigurations,
    Permissions,
    VulnerableSoftware,
    SecuritySettings
}

public enum AuditCollectionState
{
    NotCollected,
    Collected,
    PartiallyCollected,
    CollectionFailed
}

/// <summary>
/// Indique si une catégorie d'audit a réellement été collectée ou non.
/// </summary>
public sealed record AuditCategoryCoverage(
    SystemAuditCategory Category,
    AuditCollectionState State,
    string? CollectorName = null,
    string? Notes = null);

public sealed record OpenPortObservation(
    string Protocol,
    string LocalAddress,
    int Port,
    int? ProcessId = null,
    string? ProcessName = null,
    bool IsListening = true,
    bool IsPubliclyExposed = false);

public sealed record ActiveServiceObservation(
    string ServiceName,
    string DisplayName,
    string Status,
    string StartMode,
    string? BinaryPath = null,
    string? ServiceAccount = null,
    bool? IsSigned = null);

public sealed record ConfigurationObservation(
    string Component,
    string SettingKey,
    string ObservedValue,
    string ExpectedSafeValue,
    string? Description = null);

public sealed record PermissionObservation(
    string ResourcePath,
    string ResourceType,
    string Principal,
    string AccessRights,
    bool IsOverlyPermissive = false);

public sealed record InstalledSoftwareObservation(
    string Name,
    string Version,
    string? Publisher = null,
    string? InstallLocation = null,
    IReadOnlyList<string>? KnownCveIds = null);

public sealed record SecuritySettingObservation(
    string SettingName,
    string Category,
    string CurrentValue,
    string RecommendedValue,
    bool IsCompliant);

/// <summary>
/// Instantané en lecture seule des ressources réellement collectées sur un hôte.
/// Les collections null ou marquées NotCollected ne sont jamais supposées inspectées.
/// </summary>
public sealed record SystemAuditSnapshot(
    string HostId,
    DateTimeOffset CollectedAt,
    IReadOnlyDictionary<SystemAuditCategory, AuditCategoryCoverage> Coverage,
    IReadOnlyList<OpenPortObservation>? OpenPorts = null,
    IReadOnlyList<ActiveServiceObservation>? ActiveServices = null,
    IReadOnlyList<ConfigurationObservation>? Configurations = null,
    IReadOnlyList<PermissionObservation>? Permissions = null,
    IReadOnlyList<InstalledSoftwareObservation>? InstalledSoftware = null,
    IReadOnlyList<SecuritySettingObservation>? SecuritySettings = null);

public sealed record SystemAuditFinding(
    string FindingId,
    SystemAuditCategory Category,
    AlertSeverity Severity,
    ConfidenceLevel Confidence,
    string RuleId,
    string Title,
    string Explanation,
    string ObservedValue,
    string ExpectedValue,
    string EvidenceReference,
    string RecommendedAction);

public sealed record SystemAuditReport(
    Guid ReportId,
    string HostId,
    DateTimeOffset AnalyzedAt,
    DateTimeOffset SnapshotCollectedAt,
    IReadOnlyList<AuditCategoryCoverage> CategoryCoverage,
    IReadOnlyList<SystemAuditFinding> Findings,
    IReadOnlyList<string> UncertaintiesAndGaps)
{
    /// <summary>
    /// Convertit les constats d'audit vérifiables en événements normalisés pour la corrélation XDR.
    /// </summary>
    public IReadOnlyList<SecurityEvent> ToSecurityEvents()
    {
        return Findings.Select(f => new SecurityEvent(
            EventId: Guid.NewGuid(),
            Timestamp: SnapshotCollectedAt,
            HostId: HostId,
            Source: EventSource.SystemAudit,
            EventType: $"SystemAudit.{f.Category}",
            Description: $"{f.Title} — {f.Explanation}",
            Properties: new Dictionary<string, string>
            {
                ["FindingId"] = f.FindingId,
                ["RuleId"] = f.RuleId,
                ["Category"] = f.Category.ToString(),
                ["Severity"] = f.Severity.ToString(),
                ["ObservedValue"] = f.ObservedValue,
                ["ExpectedValue"] = f.ExpectedValue,
                ["EvidenceReference"] = f.EvidenceReference
            })).ToArray();
    }
}
