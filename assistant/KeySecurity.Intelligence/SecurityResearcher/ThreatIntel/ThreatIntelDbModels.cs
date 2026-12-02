namespace KeySecurity.Intelligence.SecurityResearcher.ThreatIntel;

public enum ThreatIntelSourceKind
{
    MitreAttackEnterprise,
    CveListV5
}

public enum SyncStatus
{
    Running,
    Succeeded,
    Failed,
    SkippedUnchanged
}

public sealed record ThreatIntelDatabaseOptions(
    string DatabasePath,
    string? BackupDirectory = null,
    bool EnableFts5 = true,
    int CommandTimeoutSeconds = 60);

public sealed record SourceValidationResult(
    bool IsValid,
    string SourceKey,
    string? SourceVersion,
    DateTimeOffset? SourceDate,
    string? Fingerprint,
    int EstimatedItemCount,
    IReadOnlyList<string> Warnings,
    string? ErrorMessage = null);

public sealed record ImportErrorRecord(
    long ErrorId,
    string SyncId,
    string SourceKey,
    string? ItemIdentifier,
    string? FilePath,
    string ErrorType,
    string ErrorMessage,
    DateTimeOffset OccurredAt);

public sealed record SyncRunRecord(
    string SyncId,
    string SourceKey,
    DateTimeOffset StartedAt,
    DateTimeOffset? CompletedAt,
    SyncStatus Status,
    string? SourceVersion,
    DateTimeOffset? SourceDate,
    string? SourceFingerprint,
    int TotalScanned,
    int ImportedCount,
    int UpdatedCount,
    int SkippedCount,
    int RejectedCount,
    int ErrorCount,
    string? BackupPath,
    string? Notes);

public sealed record SyncReport(
    string SyncId,
    string SourceKey,
    SyncStatus Status,
    string? SourceVersion,
    DateTimeOffset? SourceDate,
    string? SourceFingerprint,
    int TotalScanned,
    int ImportedCount,
    int UpdatedCount,
    int SkippedCount,
    int RejectedCount,
    int ErrorCount,
    bool IntegrityVerified,
    bool Fts5Enabled,
    string? BackupPath,
    IReadOnlyList<string> Warnings,
    IReadOnlyList<ImportErrorRecord> Errors,
    string? FailureReason = null);

public sealed record DataSourceRecord(
    string SourceKey,
    string DisplayName,
    string SourcePath,
    string? Version,
    DateTimeOffset? SourceDate,
    string? Fingerprint,
    int RecordCount,
    DateTimeOffset LastSyncedAt,
    string LastSyncId);

public sealed record AttackExternalReferenceRecord(
    string SourceName,
    string? ExternalId,
    string? Url,
    string? Description);

public sealed record AttackTacticRecord(
    string StixId,
    string ExternalId,
    string ShortName,
    string Name,
    string Description,
    string? Url,
    bool IsRevoked,
    bool IsDeprecated,
    DateTimeOffset? ModifiedAt);

public sealed record AttackTechniqueRecord(
    string StixId,
    string AttackId,
    string Name,
    string Description,
    bool IsSubtechnique,
    string? ParentAttackId,
    string? ParentStixId,
    IReadOnlyList<string> Tactics,
    IReadOnlyList<string> Platforms,
    IReadOnlyList<string> DataSources,
    string? DetectionText,
    string? Url,
    bool IsRevoked,
    bool IsDeprecated,
    string? RevokedByStixId,
    DateTimeOffset? ModifiedAt);

public sealed record AttackObjectRecord(
    string StixId,
    string StixType,
    string? ExternalId,
    string Name,
    string Description,
    bool IsRevoked,
    bool IsDeprecated,
    string? RevokedByStixId,
    DateTimeOffset? CreatedAt,
    DateTimeOffset? ModifiedAt);

public sealed record AttackRelationshipRecord(
    string StixId,
    string RelationshipType,
    string SourceRef,
    string TargetRef,
    string? Description,
    bool IsRevoked,
    bool IsDeprecated,
    DateTimeOffset? ModifiedAt);

public sealed record CveAffectedProductRecord(
    string CveId,
    string ContainerSource,
    string? Vendor,
    string? Product,
    string? PackageName,
    string? DefaultStatus,
    string? VersionsJson,
    string? PlatformsJson,
    string? CpesJson);

public sealed record CveReferenceRecord(
    string CveId,
    string ContainerSource,
    string Url,
    string? Name,
    string? TagsJson);

public sealed record CveWeaknessRecord(
    string CveId,
    string ContainerSource,
    string? CweId,
    string Description,
    string? Lang);

public sealed record CveRecordSummary(
    string CveId,
    string State,
    string? AssignerShortName,
    DateTimeOffset? DateReserved,
    DateTimeOffset? DatePublished,
    DateTimeOffset? DateUpdated,
    string? Title,
    string PrimaryDescription,
    double? HighestCvssScore,
    string? HighestSeverity,
    IReadOnlyList<CveAffectedProductRecord> AffectedProducts,
    IReadOnlyList<CveReferenceRecord> References,
    IReadOnlyList<CveWeaknessRecord> Weaknesses);

public sealed record ThreatIntelDatabaseStatus(
    string DatabasePath,
    bool Exists,
    bool Fts5Enabled,
    int AttackObjectCount,
    int AttackTacticCount,
    int AttackTechniqueCount,
    int AttackRelationshipCount,
    int CveRecordCount,
    int CveAffectedProductCount,
    int CveWeaknessCount,
    int ImportErrorCount,
    IReadOnlyList<DataSourceRecord> DataSources,
    IReadOnlyList<SyncRunRecord> RecentSyncs);
