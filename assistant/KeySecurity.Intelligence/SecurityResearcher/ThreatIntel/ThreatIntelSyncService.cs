using Microsoft.Data.Sqlite;

namespace KeySecurity.Intelligence.SecurityResearcher.ThreatIntel;

/// <summary>
/// Orchestrateur de synchronisation idempotente et transactionnelle pour MITRE ATT&amp;CK Enterprise et CVE List V5.
/// Garantit la validation préalable des sources, la sauvegarde avant modification,
/// le rollback sur interruption et la conservation de la dernière base valide.
/// </summary>
public sealed class ThreatIntelSyncService
{
    private readonly ThreatIntelSqliteStore _store;
    private readonly MitreAttackStixImporter _mitreImporter;
    private readonly CveListV5Importer _cveImporter;

    public ThreatIntelSyncService(
        ThreatIntelSqliteStore store,
        MitreAttackStixImporter? mitreImporter = null,
        CveListV5Importer? cveImporter = null)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _mitreImporter = mitreImporter ?? new MitreAttackStixImporter();
        _cveImporter = cveImporter ?? new CveListV5Importer();
    }

    public Task<SyncReport> SyncMitreAttackAsync(
        string bundlePath,
        bool forceReimport = false,
        CancellationToken cancellationToken = default)
    {
        return SyncMitreAttackInternalAsync(bundlePath, forceReimport, beforeCommitHook: null, cancellationToken);
    }

    public Task<SyncReport> SyncCveListV5Async(
        string extractedRootPath,
        bool forceReimport = false,
        CancellationToken cancellationToken = default)
    {
        return SyncCveListV5InternalAsync(extractedRootPath, forceReimport, beforeCommitHook: null, cancellationToken);
    }

    public async Task<IReadOnlyList<SyncReport>> SyncAllAsync(
        string mitreBundlePath,
        string cveExtractedPath,
        bool forceReimport = false,
        CancellationToken cancellationToken = default)
    {
        var reports = new List<SyncReport>(2)
        {
            await SyncMitreAttackAsync(mitreBundlePath, forceReimport, cancellationToken),
            await SyncCveListV5Async(cveExtractedPath, forceReimport, cancellationToken)
        };
        return reports;
    }

    internal Task<SyncReport> SyncMitreAttackInternalAsync(
        string bundlePath,
        bool forceReimport,
        Func<SqliteConnection, SqliteTransaction, Task>? beforeCommitHook,
        CancellationToken cancellationToken)
    {
        return ExecuteSyncAsync(
            MitreAttackStixImporter.SourceKey,
            () => _mitreImporter.ValidateSourceAsync(bundlePath, cancellationToken),
            (validation, syncId, connection, transaction, fts5Enabled) =>
                _mitreImporter.ImportWithinTransactionAsync(
                    bundlePath, validation, syncId, connection, transaction, fts5Enabled, cancellationToken),
            forceReimport,
            beforeCommitHook,
            cancellationToken);
    }

    internal Task<SyncReport> SyncCveListV5InternalAsync(
        string extractedRootPath,
        bool forceReimport,
        Func<SqliteConnection, SqliteTransaction, Task>? beforeCommitHook,
        CancellationToken cancellationToken)
    {
        return ExecuteSyncAsync(
            CveListV5Importer.SourceKey,
            () => _cveImporter.ValidateSourceAsync(extractedRootPath, cancellationToken),
            (validation, syncId, connection, transaction, fts5Enabled) =>
                _cveImporter.ImportWithinTransactionAsync(
                    extractedRootPath, validation, syncId, connection, transaction, fts5Enabled, cancellationToken),
            forceReimport,
            beforeCommitHook,
            cancellationToken);
    }

    private async Task<SyncReport> ExecuteSyncAsync(
        string sourceKey,
        Func<Task<SourceValidationResult>> validateSource,
        Func<SourceValidationResult, string, SqliteConnection, SqliteTransaction, bool, Task<ImportExecutionStats>> runImport,
        bool forceReimport,
        Func<SqliteConnection, SqliteTransaction, Task>? beforeCommitHook,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var syncId = Guid.NewGuid().ToString("N");
        var startedAt = DateTimeOffset.UtcNow;

        // 1. Validation préalable des sources avant toute écriture/suppression
        var validation = await validateSource();
        if (!validation.IsValid)
        {
            var reason = validation.ErrorMessage ?? "Validation de source échouée.";
            if (File.Exists(_store.DatabasePath))
            {
                await _store.InitializeSchemaAsync(CancellationToken.None);
                await _store.RecordSyncRunAsync(
                    new SyncRunRecord(
                        syncId, sourceKey, startedAt, DateTimeOffset.UtcNow, SyncStatus.Failed,
                        validation.SourceVersion, validation.SourceDate, validation.Fingerprint,
                        0, 0, 0, 0, 0, 1, null, reason),
                    [
                        new ImportErrorRecord(0, syncId, sourceKey, null, null, "SourceValidationFailed", reason, DateTimeOffset.UtcNow)
                    ]);
            }

            return new SyncReport(
                SyncId: syncId,
                SourceKey: sourceKey,
                Status: SyncStatus.Failed,
                SourceVersion: validation.SourceVersion,
                SourceDate: validation.SourceDate,
                SourceFingerprint: validation.Fingerprint,
                TotalScanned: 0,
                ImportedCount: 0,
                UpdatedCount: 0,
                SkippedCount: 0,
                RejectedCount: 0,
                ErrorCount: 1,
                IntegrityVerified: File.Exists(_store.DatabasePath) && await _store.VerifyIntegrityAsync(CancellationToken.None),
                Fts5Enabled: File.Exists(_store.DatabasePath) && await _store.IsFts5EnabledAsync(CancellationToken.None),
                BackupPath: null,
                Warnings: validation.Warnings,
                Errors:
                [
                    new ImportErrorRecord(0, syncId, sourceKey, null, null, "SourceValidationFailed", reason, DateTimeOffset.UtcNow)
                ],
                FailureReason: reason);
        }

        var fts5Enabled = await _store.InitializeSchemaAsync(cancellationToken);

        // 2. Idempotence : si l'empreinte de source n'a pas changé et aucune réimportation forcée
        if (!forceReimport)
        {
            var existingSource = await _store.GetDataSourceAsync(sourceKey, cancellationToken);
            if (existingSource is not null &&
                !string.IsNullOrWhiteSpace(validation.Fingerprint) &&
                string.Equals(existingSource.Fingerprint, validation.Fingerprint, StringComparison.OrdinalIgnoreCase) &&
                existingSource.RecordCount > 0)
            {
                var skippedRun = new SyncRunRecord(
                    SyncId: syncId,
                    SourceKey: sourceKey,
                    StartedAt: startedAt,
                    CompletedAt: DateTimeOffset.UtcNow,
                    Status: SyncStatus.SkippedUnchanged,
                    SourceVersion: validation.SourceVersion,
                    SourceDate: validation.SourceDate,
                    SourceFingerprint: validation.Fingerprint,
                    TotalScanned: validation.EstimatedItemCount,
                    ImportedCount: 0,
                    UpdatedCount: 0,
                    SkippedCount: validation.EstimatedItemCount,
                    RejectedCount: 0,
                    ErrorCount: 0,
                    BackupPath: null,
                    Notes: "Source inchangée (empreinte identique) ; synchronisation ignorée de manière idempotente.");

                await _store.RecordSyncRunAsync(skippedRun);

                return new SyncReport(
                    SyncId: syncId,
                    SourceKey: sourceKey,
                    Status: SyncStatus.SkippedUnchanged,
                    SourceVersion: validation.SourceVersion,
                    SourceDate: validation.SourceDate,
                    SourceFingerprint: validation.Fingerprint,
                    TotalScanned: validation.EstimatedItemCount,
                    ImportedCount: 0,
                    UpdatedCount: 0,
                    SkippedCount: validation.EstimatedItemCount,
                    RejectedCount: 0,
                    ErrorCount: 0,
                    IntegrityVerified: await _store.VerifyIntegrityAsync(cancellationToken),
                    Fts5Enabled: fts5Enabled,
                    BackupPath: null,
                    Warnings: validation.Warnings,
                    Errors: Array.Empty<ImportErrorRecord>());
            }
        }

        // 3. Sauvegarde avant opération destructive si la base existe déjà et n'est pas vide
        var backupPath = await _store.CreateBackupAsync(cancellationToken: cancellationToken);

        await using var connection = _store.CreateConnection(readOnly: false);
        await connection.OpenAsync(cancellationToken);

        await using (var pragmaCmd = connection.CreateCommand())
        {
            pragmaCmd.CommandText = """
                PRAGMA foreign_keys = ON;
                PRAGMA journal_mode = WAL;
                PRAGMA synchronous = NORMAL;
                PRAGMA temp_store = MEMORY;
                PRAGMA cache_size = -131072;
                PRAGMA busy_timeout = 5000;
                """;
            await pragmaCmd.ExecuteNonQueryAsync(cancellationToken);
        }

        await using var transaction = (SqliteTransaction)await connection.BeginTransactionAsync(cancellationToken);

        try
        {
            // Enregistrer l'état Running dans la même transaction : si rollback, aucun état Running/Succeeded fantôme ne subsiste
            await ThreatIntelSqliteStore.UpsertSyncHistoryAsync(
                connection,
                transaction,
                new SyncRunRecord(
                    syncId, sourceKey, startedAt, null, SyncStatus.Running,
                    validation.SourceVersion, validation.SourceDate, validation.Fingerprint,
                    0, 0, 0, 0, 0, 0, backupPath, "Synchronisation en cours."),
                cancellationToken);

            var stats = await runImport(validation, syncId, connection, transaction, fts5Enabled);

            if (beforeCommitHook is not null)
                await beforeCommitHook(connection, transaction);

            var warnings = validation.Warnings.Concat(stats.Warnings).ToArray();
            var notes = $"Import terminé : {stats.ImportedCount} ajouté(s), {stats.UpdatedCount} mis à jour, {stats.SkippedCount} ignoré(s), {stats.RejectedCount} rejeté(s).";

            await ThreatIntelSqliteStore.UpsertSyncHistoryAsync(
                connection,
                transaction,
                new SyncRunRecord(
                    syncId, sourceKey, startedAt, DateTimeOffset.UtcNow, SyncStatus.Succeeded,
                    validation.SourceVersion, validation.SourceDate, validation.Fingerprint,
                    stats.TotalScanned, stats.ImportedCount, stats.UpdatedCount,
                    stats.SkippedCount, stats.RejectedCount, stats.Errors.Count,
                    backupPath, notes),
                cancellationToken);

            await transaction.CommitAsync(cancellationToken);

            var integrityOk = await _store.VerifyIntegrityAsync(cancellationToken);

            return new SyncReport(
                SyncId: syncId,
                SourceKey: sourceKey,
                Status: SyncStatus.Succeeded,
                SourceVersion: validation.SourceVersion,
                SourceDate: validation.SourceDate,
                SourceFingerprint: validation.Fingerprint,
                TotalScanned: stats.TotalScanned,
                ImportedCount: stats.ImportedCount,
                UpdatedCount: stats.UpdatedCount,
                SkippedCount: stats.SkippedCount,
                RejectedCount: stats.RejectedCount,
                ErrorCount: stats.Errors.Count,
                IntegrityVerified: integrityOk,
                Fts5Enabled: fts5Enabled,
                BackupPath: backupPath,
                Warnings: warnings,
                Errors: stats.Errors);
        }
        catch (OperationCanceledException)
        {
            await transaction.RollbackAsync(CancellationToken.None);
            await connection.CloseAsync();

            const string cancelReason = "Synchronisation annulée avant validation de la transaction ; dernière base valide conservée.";
            await _store.RecordSyncRunAsync(
                new SyncRunRecord(
                    syncId, sourceKey, startedAt, DateTimeOffset.UtcNow, SyncStatus.Failed,
                    validation.SourceVersion, validation.SourceDate, validation.Fingerprint,
                    0, 0, 0, 0, 0, 1, backupPath, cancelReason),
                [
                    new ImportErrorRecord(0, syncId, sourceKey, null, null, "SyncCanceled", cancelReason, DateTimeOffset.UtcNow)
                ]);

            throw;
        }
        catch (Exception ex)
        {
            await transaction.RollbackAsync(CancellationToken.None);
            await connection.CloseAsync();

            var failureReason = $"Transaction annulée suite à une erreur ({ex.GetType().Name}) : {ex.Message}";
            await _store.RecordSyncRunAsync(
                new SyncRunRecord(
                    syncId, sourceKey, startedAt, DateTimeOffset.UtcNow, SyncStatus.Failed,
                    validation.SourceVersion, validation.SourceDate, validation.Fingerprint,
                    0, 0, 0, 0, 0, 1, backupPath, failureReason),
                [
                    new ImportErrorRecord(0, syncId, sourceKey, null, null, ex.GetType().Name, ex.Message, DateTimeOffset.UtcNow)
                ]);

            return new SyncReport(
                SyncId: syncId,
                SourceKey: sourceKey,
                Status: SyncStatus.Failed,
                SourceVersion: validation.SourceVersion,
                SourceDate: validation.SourceDate,
                SourceFingerprint: validation.Fingerprint,
                TotalScanned: 0,
                ImportedCount: 0,
                UpdatedCount: 0,
                SkippedCount: 0,
                RejectedCount: 0,
                ErrorCount: 1,
                IntegrityVerified: await _store.VerifyIntegrityAsync(CancellationToken.None),
                Fts5Enabled: fts5Enabled,
                BackupPath: backupPath,
                Warnings: validation.Warnings,
                Errors:
                [
                    new ImportErrorRecord(0, syncId, sourceKey, null, null, ex.GetType().Name, ex.Message, DateTimeOffset.UtcNow)
                ],
                FailureReason: failureReason);
        }
    }
}
