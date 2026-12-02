using System.Globalization;
using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;

namespace KeySecurity.Intelligence.SecurityResearcher.ThreatIntel;

/// <summary>
/// Gestionnaire de stockage SQLite local pour la Threat Intelligence M4
/// (MITRE ATT&amp;CK Enterprise et CVE List V5).
/// </summary>
public sealed class ThreatIntelSqliteStore
{
    public const string SchemaVersion = "1.0.0";
    private const string Fts5MetadataKey = "fts5_enabled";

    private readonly ThreatIntelDatabaseOptions _options;

    public ThreatIntelSqliteStore(string databasePath)
        : this(new ThreatIntelDatabaseOptions(databasePath))
    {
    }

    public ThreatIntelSqliteStore(ThreatIntelDatabaseOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (string.IsNullOrWhiteSpace(options.DatabasePath))
            throw new ArgumentException("Le chemin de la base SQLite est requis.", nameof(options));

        _options = options with
        {
            DatabasePath = Path.GetFullPath(options.DatabasePath)
        };
    }

    public ThreatIntelDatabaseOptions Options => _options;
    public string DatabasePath => _options.DatabasePath;

    public SqliteConnection CreateConnection(bool readOnly = false)
    {
        var builder = new SqliteConnectionStringBuilder
        {
            DataSource = _options.DatabasePath,
            Mode = readOnly ? SqliteOpenMode.ReadOnly : SqliteOpenMode.ReadWriteCreate,
            Pooling = false,
            DefaultTimeout = _options.CommandTimeoutSeconds
        };

        return new SqliteConnection(builder.ToString());
    }

    public async Task<bool> InitializeSchemaAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var directory = Path.GetDirectoryName(_options.DatabasePath);
        if (!string.IsNullOrWhiteSpace(directory))
            Directory.CreateDirectory(directory);

        await using var connection = CreateConnection(readOnly: false);
        await connection.OpenAsync(cancellationToken);

        await ExecuteNonQueryAsync(connection, """
            PRAGMA foreign_keys = ON;
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA temp_store = MEMORY;
            PRAGMA busy_timeout = 5000;
            """, cancellationToken);

        await ExecuteNonQueryAsync(connection, """
            CREATE TABLE IF NOT EXISTS schema_metadata (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS data_sources (
                source_key TEXT PRIMARY KEY,
                display_name TEXT NOT NULL,
                source_path TEXT NOT NULL,
                version TEXT NULL,
                source_date TEXT NULL,
                fingerprint TEXT NULL,
                record_count INTEGER NOT NULL,
                last_synced_at TEXT NOT NULL,
                last_sync_id TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sync_history (
                sync_id TEXT PRIMARY KEY,
                source_key TEXT NOT NULL,
                started_at TEXT NOT NULL,
                completed_at TEXT NULL,
                status TEXT NOT NULL,
                source_version TEXT NULL,
                source_date TEXT NULL,
                source_fingerprint TEXT NULL,
                total_scanned INTEGER NOT NULL,
                imported_count INTEGER NOT NULL,
                updated_count INTEGER NOT NULL,
                skipped_count INTEGER NOT NULL,
                rejected_count INTEGER NOT NULL,
                error_count INTEGER NOT NULL,
                backup_path TEXT NULL,
                notes TEXT NULL
            );

            CREATE TABLE IF NOT EXISTS import_errors (
                error_id INTEGER PRIMARY KEY AUTOINCREMENT,
                sync_id TEXT NOT NULL,
                source_key TEXT NOT NULL,
                item_identifier TEXT NULL,
                file_path TEXT NULL,
                error_type TEXT NOT NULL,
                error_message TEXT NOT NULL,
                occurred_at TEXT NOT NULL,
                FOREIGN KEY (sync_id) REFERENCES sync_history(sync_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS attack_objects (
                stix_id TEXT PRIMARY KEY,
                stix_type TEXT NOT NULL,
                external_id TEXT NULL,
                name TEXT NOT NULL,
                description TEXT NOT NULL,
                spec_version TEXT NULL,
                x_mitre_version TEXT NULL,
                created_at TEXT NULL,
                modified_at TEXT NULL,
                is_revoked INTEGER NOT NULL,
                is_deprecated INTEGER NOT NULL,
                revoked_by_stix_id TEXT NULL,
                domains_json TEXT NULL,
                platforms_json TEXT NULL,
                raw_json TEXT NOT NULL,
                source_sync_id TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS attack_tactics (
                stix_id TEXT PRIMARY KEY,
                external_id TEXT NOT NULL,
                shortname TEXT NOT NULL,
                name TEXT NOT NULL,
                description TEXT NOT NULL,
                url TEXT NULL,
                is_revoked INTEGER NOT NULL,
                is_deprecated INTEGER NOT NULL,
                modified_at TEXT NULL,
                FOREIGN KEY (stix_id) REFERENCES attack_objects(stix_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS attack_techniques (
                stix_id TEXT PRIMARY KEY,
                attack_id TEXT NOT NULL,
                name TEXT NOT NULL,
                description TEXT NOT NULL,
                is_subtechnique INTEGER NOT NULL,
                parent_attack_id TEXT NULL,
                parent_stix_id TEXT NULL,
                tactics_json TEXT NOT NULL,
                platforms_json TEXT NOT NULL,
                data_sources_json TEXT NOT NULL,
                detection_text TEXT NULL,
                url TEXT NULL,
                is_revoked INTEGER NOT NULL,
                is_deprecated INTEGER NOT NULL,
                revoked_by_stix_id TEXT NULL,
                modified_at TEXT NULL,
                FOREIGN KEY (stix_id) REFERENCES attack_objects(stix_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS attack_technique_tactics (
                technique_stix_id TEXT NOT NULL,
                tactic_shortname TEXT NOT NULL,
                PRIMARY KEY (technique_stix_id, tactic_shortname),
                FOREIGN KEY (technique_stix_id) REFERENCES attack_techniques(stix_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS attack_relationships (
                stix_id TEXT PRIMARY KEY,
                relationship_type TEXT NOT NULL,
                source_ref TEXT NOT NULL,
                target_ref TEXT NOT NULL,
                description TEXT NULL,
                created_at TEXT NULL,
                modified_at TEXT NULL,
                is_revoked INTEGER NOT NULL,
                is_deprecated INTEGER NOT NULL,
                source_sync_id TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS attack_external_references (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                stix_id TEXT NOT NULL,
                source_name TEXT NOT NULL,
                external_id TEXT NULL,
                url TEXT NULL,
                description TEXT NULL,
                FOREIGN KEY (stix_id) REFERENCES attack_objects(stix_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS cve_records (
                cve_id TEXT PRIMARY KEY,
                data_type TEXT NOT NULL,
                data_version TEXT NOT NULL,
                state TEXT NOT NULL,
                assigner_org_id TEXT NULL,
                assigner_short_name TEXT NULL,
                date_reserved TEXT NULL,
                date_published TEXT NULL,
                date_updated TEXT NULL,
                title TEXT NULL,
                primary_description TEXT NOT NULL,
                highest_cvss_score REAL NULL,
                highest_severity TEXT NULL,
                source_file_path TEXT NOT NULL,
                source_sync_id TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS cve_descriptions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                cve_id TEXT NOT NULL,
                container_source TEXT NOT NULL,
                lang TEXT NOT NULL,
                value TEXT NOT NULL,
                FOREIGN KEY (cve_id) REFERENCES cve_records(cve_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS cve_affected_products (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                cve_id TEXT NOT NULL,
                container_source TEXT NOT NULL,
                vendor TEXT NULL,
                product TEXT NULL,
                package_name TEXT NULL,
                vendor_normalized TEXT NULL,
                product_normalized TEXT NULL,
                package_normalized TEXT NULL,
                default_status TEXT NULL,
                versions_json TEXT NULL,
                platforms_json TEXT NULL,
                cpes_json TEXT NULL,
                FOREIGN KEY (cve_id) REFERENCES cve_records(cve_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS cve_references (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                cve_id TEXT NOT NULL,
                container_source TEXT NOT NULL,
                url TEXT NOT NULL,
                name TEXT NULL,
                tags_json TEXT NULL,
                FOREIGN KEY (cve_id) REFERENCES cve_records(cve_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS cve_weaknesses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                cve_id TEXT NOT NULL,
                container_source TEXT NOT NULL,
                cwe_id TEXT NULL,
                description TEXT NOT NULL,
                lang TEXT NULL,
                FOREIGN KEY (cve_id) REFERENCES cve_records(cve_id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_attack_objects_type ON attack_objects(stix_type);
            CREATE INDEX IF NOT EXISTS idx_attack_objects_ext_id ON attack_objects(external_id);
            CREATE INDEX IF NOT EXISTS idx_attack_tactics_shortname ON attack_tactics(shortname);
            CREATE INDEX IF NOT EXISTS idx_attack_tactics_ext_id ON attack_tactics(external_id);
            CREATE INDEX IF NOT EXISTS idx_attack_techniques_attack_id ON attack_techniques(attack_id);
            CREATE INDEX IF NOT EXISTS idx_attack_techniques_parent ON attack_techniques(parent_attack_id);
            CREATE INDEX IF NOT EXISTS idx_attack_relationships_source ON attack_relationships(source_ref, relationship_type);
            CREATE INDEX IF NOT EXISTS idx_attack_relationships_target ON attack_relationships(target_ref, relationship_type);
            CREATE INDEX IF NOT EXISTS idx_attack_extrefs_stix ON attack_external_references(stix_id);
            CREATE INDEX IF NOT EXISTS idx_cve_records_state ON cve_records(state);
            CREATE INDEX IF NOT EXISTS idx_cve_records_severity ON cve_records(highest_severity);
            CREATE INDEX IF NOT EXISTS idx_cve_affected_product_norm ON cve_affected_products(product_normalized, vendor_normalized);
            CREATE INDEX IF NOT EXISTS idx_cve_affected_pkg_norm ON cve_affected_products(package_normalized);
            CREATE INDEX IF NOT EXISTS idx_cve_affected_cve ON cve_affected_products(cve_id);
            CREATE INDEX IF NOT EXISTS idx_cve_references_cve ON cve_references(cve_id);
            CREATE INDEX IF NOT EXISTS idx_cve_weaknesses_cve ON cve_weaknesses(cve_id);
            CREATE INDEX IF NOT EXISTS idx_cve_weaknesses_cwe ON cve_weaknesses(cwe_id);
            CREATE INDEX IF NOT EXISTS idx_cve_descriptions_cve ON cve_descriptions(cve_id);
            CREATE INDEX IF NOT EXISTS idx_sync_history_source ON sync_history(source_key, started_at DESC);
            CREATE INDEX IF NOT EXISTS idx_import_errors_sync ON import_errors(sync_id);
            """, cancellationToken);

        var fts5Enabled = false;
        if (_options.EnableFts5)
        {
            fts5Enabled = await TryInitializeFts5TablesAsync(connection, cancellationToken);
        }

        await UpsertMetadataAsync(connection, "schema_version", SchemaVersion, cancellationToken);
        await UpsertMetadataAsync(connection, Fts5MetadataKey, fts5Enabled ? "1" : "0", cancellationToken);

        return fts5Enabled;
    }

    public async Task<string?> CreateBackupAsync(
        string? explicitBackupPath = null,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (!File.Exists(_options.DatabasePath))
            return null;

        var info = new FileInfo(_options.DatabasePath);
        if (info.Length == 0)
            return null;

        var backupDir = !string.IsNullOrWhiteSpace(_options.BackupDirectory)
            ? _options.BackupDirectory!
            : Path.Combine(Path.GetDirectoryName(_options.DatabasePath) ?? ".", "Backups");

        Directory.CreateDirectory(backupDir);

        var targetPath = !string.IsNullOrWhiteSpace(explicitBackupPath)
            ? Path.GetFullPath(explicitBackupPath)
            : Path.Combine(
                backupDir,
                $"{Path.GetFileNameWithoutExtension(_options.DatabasePath)}_{DateTimeOffset.UtcNow:yyyyMMdd_HHmmss_fff}.bak.db");

        var targetDir = Path.GetDirectoryName(targetPath);
        if (!string.IsNullOrWhiteSpace(targetDir))
            Directory.CreateDirectory(targetDir);

        await using var source = CreateConnection(readOnly: true);
        await source.OpenAsync(cancellationToken);

        var destBuilder = new SqliteConnectionStringBuilder
        {
            DataSource = targetPath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = false
        };
        await using var destination = new SqliteConnection(destBuilder.ToString());
        await destination.OpenAsync(cancellationToken);

        source.BackupDatabase(destination);
        return targetPath;
    }

    public async Task<bool> VerifyIntegrityAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!File.Exists(_options.DatabasePath))
            return false;

        await using var connection = CreateConnection(readOnly: true);
        await connection.OpenAsync(cancellationToken);

        await using var cmd = connection.CreateCommand();
        cmd.CommandText = "PRAGMA integrity_check;";
        var result = await cmd.ExecuteScalarAsync(cancellationToken) as string;
        return string.Equals(result, "ok", StringComparison.OrdinalIgnoreCase);
    }

    public async Task<bool> IsFts5EnabledAsync(CancellationToken cancellationToken = default)
    {
        if (!File.Exists(_options.DatabasePath))
            return false;

        await using var connection = CreateConnection(readOnly: true);
        await connection.OpenAsync(cancellationToken);

        return await ReadFts5EnabledAsync(connection, cancellationToken);
    }

    public async Task<ThreatIntelDatabaseStatus> GetStatusAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (!File.Exists(_options.DatabasePath))
        {
            return new ThreatIntelDatabaseStatus(
                _options.DatabasePath,
                Exists: false,
                Fts5Enabled: false,
                AttackObjectCount: 0,
                AttackTacticCount: 0,
                AttackTechniqueCount: 0,
                AttackRelationshipCount: 0,
                CveRecordCount: 0,
                CveAffectedProductCount: 0,
                CveWeaknessCount: 0,
                ImportErrorCount: 0,
                DataSources: Array.Empty<DataSourceRecord>(),
                RecentSyncs: Array.Empty<SyncRunRecord>());
        }

        await using var connection = CreateConnection(readOnly: true);
        await connection.OpenAsync(cancellationToken);

        var fts5 = await ReadFts5EnabledAsync(connection, cancellationToken);
        var attackObjects = await CountTableAsync(connection, "attack_objects", cancellationToken);
        var attackTactics = await CountTableAsync(connection, "attack_tactics", cancellationToken);
        var attackTechniques = await CountTableAsync(connection, "attack_techniques", cancellationToken);
        var attackRels = await CountTableAsync(connection, "attack_relationships", cancellationToken);
        var cves = await CountTableAsync(connection, "cve_records", cancellationToken);
        var cveProducts = await CountTableAsync(connection, "cve_affected_products", cancellationToken);
        var cveWeaknesses = await CountTableAsync(connection, "cve_weaknesses", cancellationToken);
        var importErrors = await CountTableAsync(connection, "import_errors", cancellationToken);
        var dataSources = await ReadDataSourcesAsync(connection, cancellationToken);
        var syncs = await ReadSyncHistoryAsync(connection, limit: 25, cancellationToken);

        return new ThreatIntelDatabaseStatus(
            _options.DatabasePath,
            Exists: true,
            Fts5Enabled: fts5,
            AttackObjectCount: attackObjects,
            AttackTacticCount: attackTactics,
            AttackTechniqueCount: attackTechniques,
            AttackRelationshipCount: attackRels,
            CveRecordCount: cves,
            CveAffectedProductCount: cveProducts,
            CveWeaknessCount: cveWeaknesses,
            ImportErrorCount: importErrors,
            DataSources: dataSources,
            RecentSyncs: syncs);
    }

    public async Task<DataSourceRecord?> GetDataSourceAsync(
        string sourceKey,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(sourceKey) || !File.Exists(_options.DatabasePath))
            return null;

        await using var connection = CreateConnection(readOnly: true);
        await connection.OpenAsync(cancellationToken);

        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT source_key, display_name, source_path, version, source_date, fingerprint, record_count, last_synced_at, last_sync_id
            FROM data_sources
            WHERE source_key = $sourceKey
            LIMIT 1;
            """;
        cmd.Parameters.AddWithValue("$sourceKey", sourceKey);

        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
            return null;

        return ReadDataSource(reader);
    }

    public async Task<IReadOnlyList<SyncRunRecord>> GetSyncHistoryAsync(
        int limit = 25,
        CancellationToken cancellationToken = default)
    {
        if (!File.Exists(_options.DatabasePath))
            return Array.Empty<SyncRunRecord>();

        await using var connection = CreateConnection(readOnly: true);
        await connection.OpenAsync(cancellationToken);
        return await ReadSyncHistoryAsync(connection, limit, cancellationToken);
    }

    public async Task<IReadOnlyList<ImportErrorRecord>> GetImportErrorsAsync(
        string? syncId = null,
        int limit = 100,
        CancellationToken cancellationToken = default)
    {
        if (!File.Exists(_options.DatabasePath))
            return Array.Empty<ImportErrorRecord>();

        await using var connection = CreateConnection(readOnly: true);
        await connection.OpenAsync(cancellationToken);

        await using var cmd = connection.CreateCommand();
        cmd.CommandText = syncId is null
            ? """
              SELECT error_id, sync_id, source_key, item_identifier, file_path, error_type, error_message, occurred_at
              FROM import_errors
              ORDER BY error_id DESC
              LIMIT $limit;
              """
            : """
              SELECT error_id, sync_id, source_key, item_identifier, file_path, error_type, error_message, occurred_at
              FROM import_errors
              WHERE sync_id = $syncId
              ORDER BY error_id DESC
              LIMIT $limit;
              """;

        if (syncId is not null)
            cmd.Parameters.AddWithValue("$syncId", syncId);
        cmd.Parameters.AddWithValue("$limit", limit);

        var errors = new List<ImportErrorRecord>();
        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            errors.Add(new ImportErrorRecord(
                ErrorId: reader.GetInt64(0),
                SyncId: reader.GetString(1),
                SourceKey: reader.GetString(2),
                ItemIdentifier: reader.IsDBNull(3) ? null : reader.GetString(3),
                FilePath: reader.IsDBNull(4) ? null : reader.GetString(4),
                ErrorType: reader.GetString(5),
                ErrorMessage: reader.GetString(6),
                OccurredAt: ParseTimestamp(reader.GetString(7)) ?? DateTimeOffset.UtcNow));
        }

        return errors;
    }

    public async Task<AttackTechniqueRecord?> GetTechniqueByAttackIdAsync(
        string attackId,
        bool includeRevokedOrDeprecated = false,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(attackId) || !File.Exists(_options.DatabasePath))
            return null;

        await using var connection = CreateConnection(readOnly: true);
        await connection.OpenAsync(cancellationToken);

        await using var cmd = connection.CreateCommand();
        cmd.CommandText = includeRevokedOrDeprecated
            ? """
              SELECT stix_id, attack_id, name, description, is_subtechnique, parent_attack_id, parent_stix_id,
                     tactics_json, platforms_json, data_sources_json, detection_text, url,
                     is_revoked, is_deprecated, revoked_by_stix_id, modified_at
              FROM attack_techniques
              WHERE UPPER(attack_id) = UPPER($attackId)
              ORDER BY is_revoked ASC, is_deprecated ASC
              LIMIT 1;
              """
            : """
              SELECT stix_id, attack_id, name, description, is_subtechnique, parent_attack_id, parent_stix_id,
                     tactics_json, platforms_json, data_sources_json, detection_text, url,
                     is_revoked, is_deprecated, revoked_by_stix_id, modified_at
              FROM attack_techniques
              WHERE UPPER(attack_id) = UPPER($attackId) AND is_revoked = 0 AND is_deprecated = 0
              LIMIT 1;
              """;
        cmd.Parameters.AddWithValue("$attackId", attackId.Trim());

        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken) ? ReadTechnique(reader) : null;
    }

    public async Task<IReadOnlyList<AttackTechniqueRecord>> SearchTechniquesAsync(
        string query,
        string? tacticShortName = null,
        bool includeRevokedOrDeprecated = false,
        int limit = 25,
        CancellationToken cancellationToken = default)
    {
        if (!File.Exists(_options.DatabasePath))
            return Array.Empty<AttackTechniqueRecord>();

        await using var connection = CreateConnection(readOnly: true);
        await connection.OpenAsync(cancellationToken);

        var fts5 = await ReadFts5EnabledAsync(connection, cancellationToken);
        var hasQuery = !string.IsNullOrWhiteSpace(query);
        var hasTactic = !string.IsNullOrWhiteSpace(tacticShortName);
        var normalizedTactic = tacticShortName?.Trim().ToLowerInvariant();

        var results = new List<AttackTechniqueRecord>();

        if (hasQuery && fts5)
        {
            var ftsQuery = BuildFts5Query(query);
            if (!string.IsNullOrWhiteSpace(ftsQuery))
            {
                await using var ftsCmd = connection.CreateCommand();
                var sql = new StringBuilder("""
                    SELECT t.stix_id, t.attack_id, t.name, t.description, t.is_subtechnique, t.parent_attack_id, t.parent_stix_id,
                           t.tactics_json, t.platforms_json, t.data_sources_json, t.detection_text, t.url,
                           t.is_revoked, t.is_deprecated, t.revoked_by_stix_id, t.modified_at
                    FROM attack_techniques_fts f
                    INNER JOIN attack_techniques t ON t.stix_id = f.stix_id
                    WHERE attack_techniques_fts MATCH $ftsQuery
                    """);

                if (!includeRevokedOrDeprecated)
                    sql.Append(" AND t.is_revoked = 0 AND t.is_deprecated = 0");

                if (hasTactic)
                {
                    sql.Append(" AND EXISTS (SELECT 1 FROM attack_technique_tactics tt WHERE tt.technique_stix_id = t.stix_id AND tt.tactic_shortname = $tactic)");
                    ftsCmd.Parameters.AddWithValue("$tactic", normalizedTactic!);
                }

                sql.Append(" ORDER BY bm25(attack_techniques_fts), t.attack_id ASC LIMIT $limit;");
                ftsCmd.CommandText = sql.ToString();
                ftsCmd.Parameters.AddWithValue("$ftsQuery", ftsQuery);
                ftsCmd.Parameters.AddWithValue("$limit", limit);

                await using var reader = await ftsCmd.ExecuteReaderAsync(cancellationToken);
                while (await reader.ReadAsync(cancellationToken))
                    results.Add(ReadTechnique(reader));

                return results;
            }
        }

        await using var cmd = connection.CreateCommand();
        var fallbackSql = new StringBuilder("""
            SELECT t.stix_id, t.attack_id, t.name, t.description, t.is_subtechnique, t.parent_attack_id, t.parent_stix_id,
                   t.tactics_json, t.platforms_json, t.data_sources_json, t.detection_text, t.url,
                   t.is_revoked, t.is_deprecated, t.revoked_by_stix_id, t.modified_at
            FROM attack_techniques t
            WHERE 1 = 1
            """);

        if (!includeRevokedOrDeprecated)
            fallbackSql.Append(" AND t.is_revoked = 0 AND t.is_deprecated = 0");

        if (hasQuery)
        {
            fallbackSql.Append(" AND (t.attack_id LIKE $like ESCAPE '\\' OR t.name LIKE $like ESCAPE '\\' OR t.description LIKE $like ESCAPE '\\')");
            cmd.Parameters.AddWithValue("$like", $"%{EscapeLike(query.Trim())}%");
        }

        if (hasTactic)
        {
            fallbackSql.Append(" AND EXISTS (SELECT 1 FROM attack_technique_tactics tt WHERE tt.technique_stix_id = t.stix_id AND tt.tactic_shortname = $tactic)");
            cmd.Parameters.AddWithValue("$tactic", normalizedTactic!);
        }

        fallbackSql.Append(" ORDER BY t.attack_id ASC LIMIT $limit;");
        cmd.CommandText = fallbackSql.ToString();
        cmd.Parameters.AddWithValue("$limit", limit);

        await using var fallbackReader = await cmd.ExecuteReaderAsync(cancellationToken);
        while (await fallbackReader.ReadAsync(cancellationToken))
            results.Add(ReadTechnique(fallbackReader));

        return results;
    }

    public async Task<IReadOnlyList<AttackTacticRecord>> GetTacticsAsync(
        bool includeRevokedOrDeprecated = false,
        CancellationToken cancellationToken = default)
    {
        if (!File.Exists(_options.DatabasePath))
            return Array.Empty<AttackTacticRecord>();

        await using var connection = CreateConnection(readOnly: true);
        await connection.OpenAsync(cancellationToken);

        await using var cmd = connection.CreateCommand();
        cmd.CommandText = includeRevokedOrDeprecated
            ? """
              SELECT stix_id, external_id, shortname, name, description, url, is_revoked, is_deprecated, modified_at
              FROM attack_tactics
              ORDER BY external_id ASC;
              """
            : """
              SELECT stix_id, external_id, shortname, name, description, url, is_revoked, is_deprecated, modified_at
              FROM attack_tactics
              WHERE is_revoked = 0 AND is_deprecated = 0
              ORDER BY external_id ASC;
              """;

        var list = new List<AttackTacticRecord>();
        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            list.Add(new AttackTacticRecord(
                StixId: reader.GetString(0),
                ExternalId: reader.GetString(1),
                ShortName: reader.GetString(2),
                Name: reader.GetString(3),
                Description: reader.GetString(4),
                Url: reader.IsDBNull(5) ? null : reader.GetString(5),
                IsRevoked: reader.GetInt64(6) != 0,
                IsDeprecated: reader.GetInt64(7) != 0,
                ModifiedAt: reader.IsDBNull(8) ? null : ParseTimestamp(reader.GetString(8))));
        }

        return list;
    }

    public async Task<IReadOnlyList<AttackRelationshipRecord>> GetRelationshipsForObjectAsync(
        string stixId,
        string? relationshipType = null,
        bool includeRevokedOrDeprecated = false,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(stixId) || !File.Exists(_options.DatabasePath))
            return Array.Empty<AttackRelationshipRecord>();

        await using var connection = CreateConnection(readOnly: true);
        await connection.OpenAsync(cancellationToken);

        await using var cmd = connection.CreateCommand();
        var sql = new StringBuilder("""
            SELECT stix_id, relationship_type, source_ref, target_ref, description, is_revoked, is_deprecated, modified_at
            FROM attack_relationships
            WHERE (source_ref = $stixId OR target_ref = $stixId)
            """);

        if (!string.IsNullOrWhiteSpace(relationshipType))
        {
            sql.Append(" AND relationship_type = $relType");
            cmd.Parameters.AddWithValue("$relType", relationshipType.Trim());
        }

        if (!includeRevokedOrDeprecated)
            sql.Append(" AND is_revoked = 0 AND is_deprecated = 0");

        sql.Append(" ORDER BY relationship_type ASC, stix_id ASC;");
        cmd.CommandText = sql.ToString();
        cmd.Parameters.AddWithValue("$stixId", stixId.Trim());

        var list = new List<AttackRelationshipRecord>();
        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            list.Add(new AttackRelationshipRecord(
                StixId: reader.GetString(0),
                RelationshipType: reader.GetString(1),
                SourceRef: reader.GetString(2),
                TargetRef: reader.GetString(3),
                Description: reader.IsDBNull(4) ? null : reader.GetString(4),
                IsRevoked: reader.GetInt64(5) != 0,
                IsDeprecated: reader.GetInt64(6) != 0,
                ModifiedAt: reader.IsDBNull(7) ? null : ParseTimestamp(reader.GetString(7))));
        }

        return list;
    }

    public async Task<IReadOnlyList<AttackExternalReferenceRecord>> GetExternalReferencesAsync(
        string stixId,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(stixId) || !File.Exists(_options.DatabasePath))
            return Array.Empty<AttackExternalReferenceRecord>();

        await using var connection = CreateConnection(readOnly: true);
        await connection.OpenAsync(cancellationToken);

        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT source_name, external_id, url, description
            FROM attack_external_references
            WHERE stix_id = $stixId
            ORDER BY id ASC;
            """;
        cmd.Parameters.AddWithValue("$stixId", stixId.Trim());

        var list = new List<AttackExternalReferenceRecord>();
        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            list.Add(new AttackExternalReferenceRecord(
                SourceName: reader.GetString(0),
                ExternalId: reader.IsDBNull(1) ? null : reader.GetString(1),
                Url: reader.IsDBNull(2) ? null : reader.GetString(2),
                Description: reader.IsDBNull(3) ? null : reader.GetString(3)));
        }

        return list;
    }

    public async Task<AttackObjectRecord?> GetAttackObjectByStixIdAsync(
        string stixId,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(stixId) || !File.Exists(_options.DatabasePath))
            return null;

        await using var connection = CreateConnection(readOnly: true);
        await connection.OpenAsync(cancellationToken);

        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT stix_id, stix_type, external_id, name, description, is_revoked, is_deprecated, revoked_by_stix_id, created_at, modified_at
            FROM attack_objects
            WHERE stix_id = $stixId
            LIMIT 1;
            """;
        cmd.Parameters.AddWithValue("$stixId", stixId.Trim());

        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
            return null;

        return new AttackObjectRecord(
            StixId: reader.GetString(0),
            StixType: reader.GetString(1),
            ExternalId: reader.IsDBNull(2) ? null : reader.GetString(2),
            Name: reader.GetString(3),
            Description: reader.GetString(4),
            IsRevoked: reader.GetInt64(5) != 0,
            IsDeprecated: reader.GetInt64(6) != 0,
            RevokedByStixId: reader.IsDBNull(7) ? null : reader.GetString(7),
            CreatedAt: reader.IsDBNull(8) ? null : ParseTimestamp(reader.GetString(8)),
            ModifiedAt: reader.IsDBNull(9) ? null : ParseTimestamp(reader.GetString(9)));
    }

    public async Task<CveRecordSummary?> GetCveByIdAsync(
        string cveId,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(cveId) || !File.Exists(_options.DatabasePath))
            return null;

        await using var connection = CreateConnection(readOnly: true);
        await connection.OpenAsync(cancellationToken);

        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT cve_id, state, assigner_short_name, date_reserved, date_published, date_updated,
                   title, primary_description, highest_cvss_score, highest_severity
            FROM cve_records
            WHERE UPPER(cve_id) = UPPER($cveId)
            LIMIT 1;
            """;
        cmd.Parameters.AddWithValue("$cveId", cveId.Trim());

        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
            return null;

        return await HydrateCveSummaryAsync(connection, reader, cancellationToken);
    }

    public async Task<IReadOnlyList<CveRecordSummary>> SearchCvesAsync(
        string query,
        bool includeRejected = false,
        int limit = 25,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(query) || !File.Exists(_options.DatabasePath))
            return Array.Empty<CveRecordSummary>();

        await using var connection = CreateConnection(readOnly: true);
        await connection.OpenAsync(cancellationToken);

        var trimmed = query.Trim();
        if (trimmed.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase))
        {
            var exact = await GetCveByIdAsync(trimmed, cancellationToken);
            if (exact is not null && (includeRejected || !string.Equals(exact.State, "REJECTED", StringComparison.OrdinalIgnoreCase)))
                return [exact];
        }

        var fts5 = await ReadFts5EnabledAsync(connection, cancellationToken);
        var cveIds = new List<string>();

        if (fts5)
        {
            var ftsQuery = BuildFts5Query(trimmed);
            if (!string.IsNullOrWhiteSpace(ftsQuery))
            {
                await using var ftsCmd = connection.CreateCommand();
                ftsCmd.CommandText = includeRejected
                    ? """
                      SELECT r.cve_id
                      FROM cve_records_fts f
                      INNER JOIN cve_records r ON r.cve_id = f.cve_id
                      WHERE cve_records_fts MATCH $ftsQuery
                      ORDER BY bm25(cve_records_fts), r.cve_id DESC
                      LIMIT $limit;
                      """
                    : """
                      SELECT r.cve_id
                      FROM cve_records_fts f
                      INNER JOIN cve_records r ON r.cve_id = f.cve_id
                      WHERE cve_records_fts MATCH $ftsQuery AND UPPER(r.state) <> 'REJECTED'
                      ORDER BY bm25(cve_records_fts), r.cve_id DESC
                      LIMIT $limit;
                      """;
                ftsCmd.Parameters.AddWithValue("$ftsQuery", ftsQuery);
                ftsCmd.Parameters.AddWithValue("$limit", limit);

                await using var reader = await ftsCmd.ExecuteReaderAsync(cancellationToken);
                while (await reader.ReadAsync(cancellationToken))
                    cveIds.Add(reader.GetString(0));
            }
        }
        else
        {
            await using var cmd = connection.CreateCommand();
            cmd.CommandText = includeRejected
                ? """
                  SELECT cve_id
                  FROM cve_records
                  WHERE cve_id LIKE $like ESCAPE '\' OR title LIKE $like ESCAPE '\' OR primary_description LIKE $like ESCAPE '\'
                  ORDER BY date_published DESC, cve_id DESC
                  LIMIT $limit;
                  """
                : """
                  SELECT cve_id
                  FROM cve_records
                  WHERE UPPER(state) <> 'REJECTED'
                    AND (cve_id LIKE $like ESCAPE '\' OR title LIKE $like ESCAPE '\' OR primary_description LIKE $like ESCAPE '\')
                  ORDER BY date_published DESC, cve_id DESC
                  LIMIT $limit;
                  """;
            cmd.Parameters.AddWithValue("$like", $"%{EscapeLike(trimmed)}%");
            cmd.Parameters.AddWithValue("$limit", limit);

            await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken))
                cveIds.Add(reader.GetString(0));
        }

        var summaries = new List<CveRecordSummary>(cveIds.Count);
        foreach (var id in cveIds)
        {
            var summary = await GetCveByIdAsync(id, cancellationToken);
            if (summary is not null)
                summaries.Add(summary);
        }

        return summaries;
    }

    public async Task<IReadOnlyList<CveRecordSummary>> FindCvesByProductAsync(
        string softwareName,
        string? publisher = null,
        int limit = 50,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(softwareName) || !File.Exists(_options.DatabasePath))
            return Array.Empty<CveRecordSummary>();

        await using var connection = CreateConnection(readOnly: true);
        await connection.OpenAsync(cancellationToken);

        var normSoftware = NormalizeToken(softwareName);
        var normPublisher = string.IsNullOrWhiteSpace(publisher) ? null : NormalizeToken(publisher);

        await using var cmd = connection.CreateCommand();
        var sql = new StringBuilder("""
            SELECT DISTINCT r.cve_id
            FROM cve_affected_products p
            INNER JOIN cve_records r ON r.cve_id = p.cve_id
            WHERE UPPER(r.state) <> 'REJECTED'
              AND (
                    p.product_normalized = $exact
                 OR p.package_normalized = $exact
                 OR p.product_normalized LIKE $like ESCAPE '\'
                 OR p.package_normalized LIKE $like ESCAPE '\'
              )
            """);

        cmd.Parameters.AddWithValue("$exact", normSoftware);
        cmd.Parameters.AddWithValue("$like", $"%{EscapeLike(normSoftware)}%");

        if (!string.IsNullOrWhiteSpace(normPublisher))
        {
            sql.Append(" AND (p.vendor_normalized = $vendorExact OR p.vendor_normalized LIKE $vendorLike ESCAPE '\\')");
            cmd.Parameters.AddWithValue("$vendorExact", normPublisher);
            cmd.Parameters.AddWithValue("$vendorLike", $"%{EscapeLike(normPublisher)}%");
        }

        sql.Append("""
             ORDER BY
                CASE WHEN p.product_normalized = $exact OR p.package_normalized = $exact THEN 0 ELSE 1 END,
                COALESCE(r.highest_cvss_score, 0) DESC,
                r.cve_id DESC
             LIMIT $limit;
            """);
        cmd.CommandText = sql.ToString();
        cmd.Parameters.AddWithValue("$limit", limit);

        var cveIds = new List<string>();
        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
            cveIds.Add(reader.GetString(0));

        var results = new List<CveRecordSummary>(cveIds.Count);
        foreach (var id in cveIds)
        {
            var item = await GetCveByIdAsync(id, cancellationToken);
            if (item is not null)
                results.Add(item);
        }

        return results;
    }

    internal async Task RecordSyncRunAsync(
        SyncRunRecord run,
        IReadOnlyCollection<ImportErrorRecord>? errors = null)
    {
        await using var connection = CreateConnection(readOnly: false);
        await connection.OpenAsync();
        await ExecuteNonQueryAsync(connection, "PRAGMA foreign_keys = ON;", CancellationToken.None);

        await using var tx = (SqliteTransaction)await connection.BeginTransactionAsync();
        await UpsertSyncHistoryAsync(connection, tx, run, CancellationToken.None);
        if (errors is { Count: > 0 })
        {
            await InsertImportErrorsAsync(connection, tx, errors, CancellationToken.None);
        }
        await tx.CommitAsync();
    }

    internal static async Task UpsertSyncHistoryAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        SyncRunRecord run,
        CancellationToken cancellationToken)
    {
        await using var cmd = connection.CreateCommand();
        cmd.Transaction = transaction;
        cmd.CommandText = """
            INSERT INTO sync_history (
                sync_id, source_key, started_at, completed_at, status,
                source_version, source_date, source_fingerprint,
                total_scanned, imported_count, updated_count, skipped_count, rejected_count, error_count,
                backup_path, notes
            )
            VALUES (
                $syncId, $sourceKey, $startedAt, $completedAt, $status,
                $sourceVersion, $sourceDate, $sourceFingerprint,
                $totalScanned, $importedCount, $updatedCount, $skippedCount, $rejectedCount, $errorCount,
                $backupPath, $notes
            )
            ON CONFLICT(sync_id) DO UPDATE SET
                completed_at = excluded.completed_at,
                status = excluded.status,
                source_version = excluded.source_version,
                source_date = excluded.source_date,
                source_fingerprint = excluded.source_fingerprint,
                total_scanned = excluded.total_scanned,
                imported_count = excluded.imported_count,
                updated_count = excluded.updated_count,
                skipped_count = excluded.skipped_count,
                rejected_count = excluded.rejected_count,
                error_count = excluded.error_count,
                backup_path = excluded.backup_path,
                notes = excluded.notes;
            """;

        cmd.Parameters.AddWithValue("$syncId", run.SyncId);
        cmd.Parameters.AddWithValue("$sourceKey", run.SourceKey);
        cmd.Parameters.AddWithValue("$startedAt", run.StartedAt.ToUniversalTime().ToString("O"));
        cmd.Parameters.AddWithValue("$completedAt", (object?)run.CompletedAt?.ToUniversalTime().ToString("O") ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$status", run.Status.ToString());
        cmd.Parameters.AddWithValue("$sourceVersion", (object?)run.SourceVersion ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$sourceDate", (object?)run.SourceDate?.ToUniversalTime().ToString("O") ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$sourceFingerprint", (object?)run.SourceFingerprint ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$totalScanned", run.TotalScanned);
        cmd.Parameters.AddWithValue("$importedCount", run.ImportedCount);
        cmd.Parameters.AddWithValue("$updatedCount", run.UpdatedCount);
        cmd.Parameters.AddWithValue("$skippedCount", run.SkippedCount);
        cmd.Parameters.AddWithValue("$rejectedCount", run.RejectedCount);
        cmd.Parameters.AddWithValue("$errorCount", run.ErrorCount);
        cmd.Parameters.AddWithValue("$backupPath", (object?)run.BackupPath ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$notes", (object?)run.Notes ?? DBNull.Value);

        await cmd.ExecuteNonQueryAsync(cancellationToken);
    }

    internal static async Task InsertImportErrorsAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        IEnumerable<ImportErrorRecord> errors,
        CancellationToken cancellationToken)
    {
        await using var cmd = connection.CreateCommand();
        cmd.Transaction = transaction;
        cmd.CommandText = """
            INSERT INTO import_errors (sync_id, source_key, item_identifier, file_path, error_type, error_message, occurred_at)
            VALUES ($syncId, $sourceKey, $itemId, $filePath, $errorType, $errorMessage, $occurredAt);
            """;

        var pSync = cmd.Parameters.Add("$syncId", SqliteType.Text);
        var pSource = cmd.Parameters.Add("$sourceKey", SqliteType.Text);
        var pItem = cmd.Parameters.Add("$itemId", SqliteType.Text);
        var pPath = cmd.Parameters.Add("$filePath", SqliteType.Text);
        var pType = cmd.Parameters.Add("$errorType", SqliteType.Text);
        var pMsg = cmd.Parameters.Add("$errorMessage", SqliteType.Text);
        var pAt = cmd.Parameters.Add("$occurredAt", SqliteType.Text);
        await cmd.PrepareAsync(cancellationToken);

        foreach (var err in errors)
        {
            cancellationToken.ThrowIfCancellationRequested();
            pSync.Value = err.SyncId;
            pSource.Value = err.SourceKey;
            pItem.Value = (object?)err.ItemIdentifier ?? DBNull.Value;
            pPath.Value = (object?)err.FilePath ?? DBNull.Value;
            pType.Value = err.ErrorType;
            pMsg.Value = err.ErrorMessage;
            pAt.Value = err.OccurredAt.ToUniversalTime().ToString("O");
            await cmd.ExecuteNonQueryAsync(cancellationToken);
        }
    }

    internal static async Task UpsertDataSourceAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        DataSourceRecord source,
        CancellationToken cancellationToken)
    {
        await using var cmd = connection.CreateCommand();
        cmd.Transaction = transaction;
        cmd.CommandText = """
            INSERT INTO data_sources (
                source_key, display_name, source_path, version, source_date, fingerprint, record_count, last_synced_at, last_sync_id
            )
            VALUES (
                $sourceKey, $displayName, $sourcePath, $version, $sourceDate, $fingerprint, $recordCount, $lastSyncedAt, $lastSyncId
            )
            ON CONFLICT(source_key) DO UPDATE SET
                display_name = excluded.display_name,
                source_path = excluded.source_path,
                version = excluded.version,
                source_date = excluded.source_date,
                fingerprint = excluded.fingerprint,
                record_count = excluded.record_count,
                last_synced_at = excluded.last_synced_at,
                last_sync_id = excluded.last_sync_id;
            """;

        cmd.Parameters.AddWithValue("$sourceKey", source.SourceKey);
        cmd.Parameters.AddWithValue("$displayName", source.DisplayName);
        cmd.Parameters.AddWithValue("$sourcePath", source.SourcePath);
        cmd.Parameters.AddWithValue("$version", (object?)source.Version ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$sourceDate", (object?)source.SourceDate?.ToUniversalTime().ToString("O") ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$fingerprint", (object?)source.Fingerprint ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$recordCount", source.RecordCount);
        cmd.Parameters.AddWithValue("$lastSyncedAt", source.LastSyncedAt.ToUniversalTime().ToString("O"));
        cmd.Parameters.AddWithValue("$lastSyncId", source.LastSyncId);

        await cmd.ExecuteNonQueryAsync(cancellationToken);
    }

    internal static async Task<bool> ReadFts5EnabledAsync(
        SqliteConnection connection,
        CancellationToken cancellationToken)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = "SELECT value FROM schema_metadata WHERE key = $key LIMIT 1;";
        cmd.Parameters.AddWithValue("$key", Fts5MetadataKey);
        var val = await cmd.ExecuteScalarAsync(cancellationToken) as string;
        return val == "1";
    }

    internal static string NormalizeToken(string value)
    {
        return value.Trim().ToLowerInvariant();
    }

    private static async Task<bool> TryInitializeFts5TablesAsync(
        SqliteConnection connection,
        CancellationToken cancellationToken)
    {
        try
        {
            await ExecuteNonQueryAsync(connection, """
                CREATE VIRTUAL TABLE IF NOT EXISTS attack_techniques_fts USING fts5(
                    stix_id UNINDEXED,
                    attack_id,
                    name,
                    description,
                    tactics,
                    platforms,
                    detection_text
                );

                CREATE VIRTUAL TABLE IF NOT EXISTS cve_records_fts USING fts5(
                    cve_id UNINDEXED,
                    title,
                    primary_description,
                    affected_summary,
                    cwe_summary
                );
                """, cancellationToken);

            return true;
        }
        catch (SqliteException)
        {
            return false;
        }
    }

    private static async Task UpsertMetadataAsync(
        SqliteConnection connection,
        string key,
        string value,
        CancellationToken cancellationToken)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            INSERT INTO schema_metadata (key, value)
            VALUES ($key, $value)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value;
            """;
        cmd.Parameters.AddWithValue("$key", key);
        cmd.Parameters.AddWithValue("$value", value);
        await cmd.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task ExecuteNonQueryAsync(
        SqliteConnection connection,
        string sql,
        CancellationToken cancellationToken)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = sql;
        await cmd.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task<int> CountTableAsync(
        SqliteConnection connection,
        string tableName,
        CancellationToken cancellationToken)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = $"SELECT COUNT(*) FROM {tableName};";
        var count = await cmd.ExecuteScalarAsync(cancellationToken);
        return Convert.ToInt32(count, CultureInfo.InvariantCulture);
    }

    private static async Task<IReadOnlyList<DataSourceRecord>> ReadDataSourcesAsync(
        SqliteConnection connection,
        CancellationToken cancellationToken)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT source_key, display_name, source_path, version, source_date, fingerprint, record_count, last_synced_at, last_sync_id
            FROM data_sources
            ORDER BY source_key ASC;
            """;

        var list = new List<DataSourceRecord>();
        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
            list.Add(ReadDataSource(reader));
        return list;
    }

    private static DataSourceRecord ReadDataSource(SqliteDataReader reader) =>
        new(
            SourceKey: reader.GetString(0),
            DisplayName: reader.GetString(1),
            SourcePath: reader.GetString(2),
            Version: reader.IsDBNull(3) ? null : reader.GetString(3),
            SourceDate: reader.IsDBNull(4) ? null : ParseTimestamp(reader.GetString(4)),
            Fingerprint: reader.IsDBNull(5) ? null : reader.GetString(5),
            RecordCount: reader.GetInt32(6),
            LastSyncedAt: ParseTimestamp(reader.GetString(7)) ?? DateTimeOffset.UtcNow,
            LastSyncId: reader.GetString(8));

    private static async Task<IReadOnlyList<SyncRunRecord>> ReadSyncHistoryAsync(
        SqliteConnection connection,
        int limit,
        CancellationToken cancellationToken)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT sync_id, source_key, started_at, completed_at, status,
                   source_version, source_date, source_fingerprint,
                   total_scanned, imported_count, updated_count, skipped_count, rejected_count, error_count,
                   backup_path, notes
            FROM sync_history
            ORDER BY started_at DESC
            LIMIT $limit;
            """;
        cmd.Parameters.AddWithValue("$limit", limit);

        var list = new List<SyncRunRecord>();
        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            var statusText = reader.GetString(4);
            var status = Enum.TryParse<SyncStatus>(statusText, out var parsed)
                ? parsed
                : SyncStatus.Failed;

            list.Add(new SyncRunRecord(
                SyncId: reader.GetString(0),
                SourceKey: reader.GetString(1),
                StartedAt: ParseTimestamp(reader.GetString(2)) ?? DateTimeOffset.UtcNow,
                CompletedAt: reader.IsDBNull(3) ? null : ParseTimestamp(reader.GetString(3)),
                Status: status,
                SourceVersion: reader.IsDBNull(5) ? null : reader.GetString(5),
                SourceDate: reader.IsDBNull(6) ? null : ParseTimestamp(reader.GetString(6)),
                SourceFingerprint: reader.IsDBNull(7) ? null : reader.GetString(7),
                TotalScanned: reader.GetInt32(8),
                ImportedCount: reader.GetInt32(9),
                UpdatedCount: reader.GetInt32(10),
                SkippedCount: reader.GetInt32(11),
                RejectedCount: reader.GetInt32(12),
                ErrorCount: reader.GetInt32(13),
                BackupPath: reader.IsDBNull(14) ? null : reader.GetString(14),
                Notes: reader.IsDBNull(15) ? null : reader.GetString(15)));
        }

        return list;
    }

    private static async Task<CveRecordSummary> HydrateCveSummaryAsync(
        SqliteConnection connection,
        SqliteDataReader reader,
        CancellationToken cancellationToken)
    {
        var cveId = reader.GetString(0);
        var state = reader.GetString(1);
        var assignerShortName = reader.IsDBNull(2) ? null : reader.GetString(2);
        var dateReserved = reader.IsDBNull(3) ? null : ParseTimestamp(reader.GetString(3));
        var datePublished = reader.IsDBNull(4) ? null : ParseTimestamp(reader.GetString(4));
        var dateUpdated = reader.IsDBNull(5) ? null : ParseTimestamp(reader.GetString(5));
        var title = reader.IsDBNull(6) ? null : reader.GetString(6);
        var description = reader.GetString(7);
        double? cvss = reader.IsDBNull(8) ? null : reader.GetDouble(8);
        var severity = reader.IsDBNull(9) ? null : reader.GetString(9);

        var products = new List<CveAffectedProductRecord>();
        await using (var pCmd = connection.CreateCommand())
        {
            pCmd.CommandText = """
                SELECT container_source, vendor, product, package_name, default_status, versions_json, platforms_json, cpes_json
                FROM cve_affected_products
                WHERE cve_id = $cveId
                ORDER BY id ASC;
                """;
            pCmd.Parameters.AddWithValue("$cveId", cveId);

            await using var pReader = await pCmd.ExecuteReaderAsync(cancellationToken);
            while (await pReader.ReadAsync(cancellationToken))
            {
                products.Add(new CveAffectedProductRecord(
                    CveId: cveId,
                    ContainerSource: pReader.GetString(0),
                    Vendor: pReader.IsDBNull(1) ? null : pReader.GetString(1),
                    Product: pReader.IsDBNull(2) ? null : pReader.GetString(2),
                    PackageName: pReader.IsDBNull(3) ? null : pReader.GetString(3),
                    DefaultStatus: pReader.IsDBNull(4) ? null : pReader.GetString(4),
                    VersionsJson: pReader.IsDBNull(5) ? null : pReader.GetString(5),
                    PlatformsJson: pReader.IsDBNull(6) ? null : pReader.GetString(6),
                    CpesJson: pReader.IsDBNull(7) ? null : pReader.GetString(7)));
            }
        }

        var references = new List<CveReferenceRecord>();
        await using (var rCmd = connection.CreateCommand())
        {
            rCmd.CommandText = """
                SELECT container_source, url, name, tags_json
                FROM cve_references
                WHERE cve_id = $cveId
                ORDER BY id ASC;
                """;
            rCmd.Parameters.AddWithValue("$cveId", cveId);

            await using var rReader = await rCmd.ExecuteReaderAsync(cancellationToken);
            while (await rReader.ReadAsync(cancellationToken))
            {
                references.Add(new CveReferenceRecord(
                    CveId: cveId,
                    ContainerSource: rReader.GetString(0),
                    Url: rReader.GetString(1),
                    Name: rReader.IsDBNull(2) ? null : rReader.GetString(2),
                    TagsJson: rReader.IsDBNull(3) ? null : rReader.GetString(3)));
            }
        }

        var weaknesses = new List<CveWeaknessRecord>();
        await using (var wCmd = connection.CreateCommand())
        {
            wCmd.CommandText = """
                SELECT container_source, cwe_id, description, lang
                FROM cve_weaknesses
                WHERE cve_id = $cveId
                ORDER BY id ASC;
                """;
            wCmd.Parameters.AddWithValue("$cveId", cveId);

            await using var wReader = await wCmd.ExecuteReaderAsync(cancellationToken);
            while (await wReader.ReadAsync(cancellationToken))
            {
                weaknesses.Add(new CveWeaknessRecord(
                    CveId: cveId,
                    ContainerSource: wReader.GetString(0),
                    CweId: wReader.IsDBNull(1) ? null : wReader.GetString(1),
                    Description: wReader.GetString(2),
                    Lang: wReader.IsDBNull(3) ? null : wReader.GetString(3)));
            }
        }

        return new CveRecordSummary(
            CveId: cveId,
            State: state,
            AssignerShortName: assignerShortName,
            DateReserved: dateReserved,
            DatePublished: datePublished,
            DateUpdated: dateUpdated,
            Title: title,
            PrimaryDescription: description,
            HighestCvssScore: cvss,
            HighestSeverity: severity,
            AffectedProducts: products,
            References: references,
            Weaknesses: weaknesses);
    }

    private static AttackTechniqueRecord ReadTechnique(SqliteDataReader reader) =>
        new(
            StixId: reader.GetString(0),
            AttackId: reader.GetString(1),
            Name: reader.GetString(2),
            Description: reader.GetString(3),
            IsSubtechnique: reader.GetInt64(4) != 0,
            ParentAttackId: reader.IsDBNull(5) ? null : reader.GetString(5),
            ParentStixId: reader.IsDBNull(6) ? null : reader.GetString(6),
            Tactics: DeserializeStringArray(reader.GetString(7)),
            Platforms: DeserializeStringArray(reader.GetString(8)),
            DataSources: DeserializeStringArray(reader.GetString(9)),
            DetectionText: reader.IsDBNull(10) ? null : reader.GetString(10),
            Url: reader.IsDBNull(11) ? null : reader.GetString(11),
            IsRevoked: reader.GetInt64(12) != 0,
            IsDeprecated: reader.GetInt64(13) != 0,
            RevokedByStixId: reader.IsDBNull(14) ? null : reader.GetString(14),
            ModifiedAt: reader.IsDBNull(15) ? null : ParseTimestamp(reader.GetString(15)));

    private static IReadOnlyList<string> DeserializeStringArray(string json)
    {
        if (string.IsNullOrWhiteSpace(json))
            return Array.Empty<string>();

        try
        {
            return JsonSerializer.Deserialize<string[]>(json) ?? Array.Empty<string>();
        }
        catch (JsonException)
        {
            return Array.Empty<string>();
        }
    }

    private static DateTimeOffset? ParseTimestamp(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
            return null;

        return DateTimeOffset.TryParse(
            text,
            CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
            out var dto)
            ? dto
            : null;
    }

    private static string BuildFts5Query(string input)
    {
        var tokens = new List<string>();
        var current = new StringBuilder();

        foreach (var ch in input)
        {
            if (char.IsLetterOrDigit(ch) || ch is '.' or '-' or '_')
            {
                current.Append(ch);
            }
            else if (current.Length > 0)
            {
                tokens.Add(current.ToString());
                current.Clear();
            }
        }

        if (current.Length > 0)
            tokens.Add(current.ToString());

        if (tokens.Count == 0)
            return string.Empty;

        return string.Join(" AND ", tokens.Select(t => $"\"{t.Replace("\"", "\"\"")}\""));
    }

    private static string EscapeLike(string value) =>
        value.Replace("\\", "\\\\").Replace("%", "\\%").Replace("_", "\\_");
}
