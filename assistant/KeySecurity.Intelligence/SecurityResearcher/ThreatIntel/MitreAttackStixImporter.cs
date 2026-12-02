using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Data.Sqlite;

namespace KeySecurity.Intelligence.SecurityResearcher.ThreatIntel;

/// <summary>
/// Importateur déterministe pour les bundles STIX 2.1 MITRE ATT&amp;CK Enterprise.
/// Préserve les identifiants STIX, relations, références externes et objets révoqués/dépréciés.
/// </summary>
public sealed class MitreAttackStixImporter
{
    public const string SourceKey = "mitre-attack-enterprise";
    public const string DisplayName = "MITRE ATT&CK Enterprise";

    public async Task<SourceValidationResult> ValidateSourceAsync(
        string bundlePath,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (string.IsNullOrWhiteSpace(bundlePath))
        {
            return new SourceValidationResult(
                false, SourceKey, null, null, null, 0, Array.Empty<string>(),
                "Le chemin du bundle MITRE ATT&CK est vide.");
        }

        var fullPath = Path.GetFullPath(bundlePath);
        if (!File.Exists(fullPath))
        {
            return new SourceValidationResult(
                false, SourceKey, null, null, null, 0, Array.Empty<string>(),
                $"Le fichier bundle MITRE ATT&CK est introuvable : '{fullPath}'.");
        }

        var fileInfo = new FileInfo(fullPath);
        if (fileInfo.Length == 0)
        {
            return new SourceValidationResult(
                false, SourceKey, null, null, null, 0, Array.Empty<string>(),
                $"Le fichier bundle MITRE ATT&CK est vide : '{fullPath}'.");
        }

        string fingerprint;
        await using (var hashStream = File.OpenRead(fullPath))
        {
            var hashBytes = await SHA256.HashDataAsync(hashStream, cancellationToken);
            fingerprint = Convert.ToHexStringLower(hashBytes);
        }

        try
        {
            await using var stream = File.OpenRead(fullPath);
            using var doc = await JsonDocument.ParseAsync(stream, cancellationToken: cancellationToken);

            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return new SourceValidationResult(
                    false, SourceKey, null, null, fingerprint, 0, Array.Empty<string>(),
                    "La racine du bundle STIX MITRE doit être un objet JSON.");
            }

            if (!doc.RootElement.TryGetProperty("type", out var typeProp) ||
                !string.Equals(typeProp.GetString(), "bundle", StringComparison.OrdinalIgnoreCase))
            {
                return new SourceValidationResult(
                    false, SourceKey, null, null, fingerprint, 0, Array.Empty<string>(),
                    "Le fichier JSON MITRE ne déclare pas type='bundle'.");
            }

            if (!doc.RootElement.TryGetProperty("objects", out var objectsProp) ||
                objectsProp.ValueKind != JsonValueKind.Array)
            {
                return new SourceValidationResult(
                    false, SourceKey, null, null, fingerprint, 0, Array.Empty<string>(),
                    "Le bundle STIX MITRE ne contient pas de tableau 'objects'.");
            }

            string? version = null;
            DateTimeOffset? modified = null;
            var count = 0;

            foreach (var obj in objectsProp.EnumerateArray())
            {
                cancellationToken.ThrowIfCancellationRequested();
                count++;
                if (obj.ValueKind != JsonValueKind.Object)
                    continue;

                if (obj.TryGetProperty("type", out var objType) &&
                    string.Equals(objType.GetString(), "x-mitre-collection", StringComparison.OrdinalIgnoreCase))
                {
                    if (obj.TryGetProperty("x_mitre_version", out var vProp))
                        version = vProp.GetString();
                    if (obj.TryGetProperty("modified", out var mProp))
                        modified = ParseTimestamp(mProp.GetString());
                }
            }

            if (count == 0)
            {
                return new SourceValidationResult(
                    false, SourceKey, version, modified, fingerprint, 0, Array.Empty<string>(),
                    "Le bundle STIX MITRE ne contient aucun objet.");
            }

            return new SourceValidationResult(
                true, SourceKey, version ?? "unknown", modified, fingerprint, count, Array.Empty<string>());
        }
        catch (JsonException ex)
        {
            return new SourceValidationResult(
                false, SourceKey, null, null, fingerprint, 0, Array.Empty<string>(),
                $"Bundle JSON MITRE invalide : {ex.Message}");
        }
    }

    internal async Task<ImportExecutionStats> ImportWithinTransactionAsync(
        string bundlePath,
        SourceValidationResult validation,
        string syncId,
        SqliteConnection connection,
        SqliteTransaction transaction,
        bool fts5Enabled,
        CancellationToken cancellationToken)
    {
        var fullPath = Path.GetFullPath(bundlePath);
        await using var stream = File.OpenRead(fullPath);
        using var doc = await JsonDocument.ParseAsync(stream, cancellationToken: cancellationToken);

        var objectsArray = doc.RootElement.GetProperty("objects");

        var existingObjectIds = await LoadExistingKeysAsync(connection, transaction, "SELECT stix_id FROM attack_objects;", cancellationToken);
        var existingRelationshipIds = await LoadExistingKeysAsync(connection, transaction, "SELECT stix_id FROM attack_relationships;", cancellationToken);

        var objects = new Dictionary<string, ParsedStixObject>(StringComparer.Ordinal);
        var relationships = new Dictionary<string, ParsedRelationship>(StringComparer.Ordinal);
        var revokedByMap = new Dictionary<string, string>(StringComparer.Ordinal);
        var subtechniqueOfMap = new Dictionary<string, string>(StringComparer.Ordinal);
        var errors = new List<ImportErrorRecord>();
        var warnings = new List<string>();
        var totalScanned = 0;
        var skipped = 0;
        var rejected = 0;

        foreach (var element in objectsArray.EnumerateArray())
        {
            cancellationToken.ThrowIfCancellationRequested();
            totalScanned++;

            if (element.ValueKind != JsonValueKind.Object)
            {
                rejected++;
                errors.Add(new ImportErrorRecord(0, syncId, SourceKey, null, fullPath, "InvalidStixElement",
                    $"Élément STIX #{totalScanned} ignoré car non objet JSON.", DateTimeOffset.UtcNow));
                continue;
            }

            var stixId = GetString(element, "id");
            var stixType = GetString(element, "type");
            if (string.IsNullOrWhiteSpace(stixId) || string.IsNullOrWhiteSpace(stixType))
            {
                rejected++;
                errors.Add(new ImportErrorRecord(0, syncId, SourceKey, stixId, fullPath, "MissingStixIdentity",
                    $"Objet STIX #{totalScanned} sans 'id' ou 'type'.", DateTimeOffset.UtcNow));
                continue;
            }

            if (string.Equals(stixType, "relationship", StringComparison.OrdinalIgnoreCase))
            {
                var relType = GetString(element, "relationship_type");
                var sourceRef = GetString(element, "source_ref");
                var targetRef = GetString(element, "target_ref");
                if (string.IsNullOrWhiteSpace(relType) ||
                    string.IsNullOrWhiteSpace(sourceRef) ||
                    string.IsNullOrWhiteSpace(targetRef))
                {
                    rejected++;
                    errors.Add(new ImportErrorRecord(0, syncId, SourceKey, stixId, fullPath, "InvalidRelationship",
                        $"Relation STIX '{stixId}' incomplète (relationship_type/source_ref/target_ref).", DateTimeOffset.UtcNow));
                    continue;
                }

                var isRevokedRel = GetBool(element, "revoked");
                var isDeprecatedRel = GetBool(element, "x_mitre_deprecated");

                if (!relationships.TryAdd(stixId, new ParsedRelationship(
                    stixId, relType, sourceRef, targetRef, GetString(element, "description"),
                    GetString(element, "created"), GetString(element, "modified"),
                    isRevokedRel, isDeprecatedRel)))
                {
                    skipped++;
                }

                if (!isRevokedRel && !isDeprecatedRel)
                {
                    if (string.Equals(relType, "revoked-by", StringComparison.OrdinalIgnoreCase))
                        revokedByMap[sourceRef] = targetRef;
                    else if (string.Equals(relType, "subtechnique-of", StringComparison.OrdinalIgnoreCase))
                        subtechniqueOfMap[sourceRef] = targetRef;
                }

                continue;
            }

            var extRefs = ParseExternalReferences(element);
            var mitrePrimaryRef = extRefs.FirstOrDefault(r =>
                string.Equals(r.SourceName, "mitre-attack", StringComparison.OrdinalIgnoreCase) &&
                !string.IsNullOrWhiteSpace(r.ExternalId));

            var domains = GetStringArray(element, "x_mitre_domains");
            var platforms = GetStringArray(element, "x_mitre_platforms");
            var dataSources = GetStringArray(element, "x_mitre_data_sources");
            var tactics = ParseKillChainTactics(element);

            var parsed = new ParsedStixObject(
                StixId: stixId,
                StixType: stixType,
                ExternalId: mitrePrimaryRef?.ExternalId,
                PrimaryUrl: mitrePrimaryRef?.Url,
                Name: GetString(element, "name") ?? stixId,
                Description: GetString(element, "description") ?? string.Empty,
                SpecVersion: GetString(element, "spec_version"),
                XMitreVersion: GetString(element, "x_mitre_version"),
                CreatedAt: GetString(element, "created"),
                ModifiedAt: GetString(element, "modified"),
                IsRevoked: GetBool(element, "revoked"),
                IsDeprecated: GetBool(element, "x_mitre_deprecated"),
                ShortName: GetString(element, "x_mitre_shortname"),
                IsSubtechnique: GetBool(element, "x_mitre_is_subtechnique"),
                DetectionText: GetString(element, "x_mitre_detection"),
                Domains: domains,
                Platforms: platforms,
                DataSources: dataSources,
                Tactics: tactics,
                ExternalReferences: extRefs,
                RawJson: element.GetRawText());

            if (!objects.TryAdd(stixId, parsed))
                skipped++;
        }

        // Nettoyage complet dans la transaction avant réinsertion idempotente
        await ExecuteSqlAsync(connection, transaction, """
            DELETE FROM attack_technique_tactics;
            DELETE FROM attack_external_references;
            DELETE FROM attack_techniques;
            DELETE FROM attack_tactics;
            DELETE FROM attack_relationships;
            DELETE FROM attack_objects;
            """, cancellationToken);

        if (fts5Enabled)
        {
            await ExecuteSqlAsync(connection, transaction, "DELETE FROM attack_techniques_fts;", cancellationToken);
        }

        var importedCount = 0;
        var updatedCount = 0;

        // Préparer les commandes d'insertion
        await using var insertObjCmd = connection.CreateCommand();
        insertObjCmd.Transaction = transaction;
        insertObjCmd.CommandText = """
            INSERT INTO attack_objects (
                stix_id, stix_type, external_id, name, description, spec_version, x_mitre_version,
                created_at, modified_at, is_revoked, is_deprecated, revoked_by_stix_id,
                domains_json, platforms_json, raw_json, source_sync_id
            ) VALUES (
                $stixId, $stixType, $extId, $name, $desc, $specVer, $mitreVer,
                $created, $modified, $revoked, $deprecated, $revokedBy,
                $domains, $platforms, $rawJson, $syncId
            );
            """;
        var pObjId = insertObjCmd.Parameters.Add("$stixId", SqliteType.Text);
        var pObjType = insertObjCmd.Parameters.Add("$stixType", SqliteType.Text);
        var pObjExt = insertObjCmd.Parameters.Add("$extId", SqliteType.Text);
        var pObjName = insertObjCmd.Parameters.Add("$name", SqliteType.Text);
        var pObjDesc = insertObjCmd.Parameters.Add("$desc", SqliteType.Text);
        var pObjSpec = insertObjCmd.Parameters.Add("$specVer", SqliteType.Text);
        var pObjMVer = insertObjCmd.Parameters.Add("$mitreVer", SqliteType.Text);
        var pObjCreated = insertObjCmd.Parameters.Add("$created", SqliteType.Text);
        var pObjModified = insertObjCmd.Parameters.Add("$modified", SqliteType.Text);
        var pObjRev = insertObjCmd.Parameters.Add("$revoked", SqliteType.Integer);
        var pObjDep = insertObjCmd.Parameters.Add("$deprecated", SqliteType.Integer);
        var pObjRevBy = insertObjCmd.Parameters.Add("$revokedBy", SqliteType.Text);
        var pObjDomains = insertObjCmd.Parameters.Add("$domains", SqliteType.Text);
        var pObjPlatforms = insertObjCmd.Parameters.Add("$platforms", SqliteType.Text);
        var pObjRaw = insertObjCmd.Parameters.Add("$rawJson", SqliteType.Text);
        var pObjSync = insertObjCmd.Parameters.Add("$syncId", SqliteType.Text);
        await insertObjCmd.PrepareAsync(cancellationToken);

        await using var insertExtRefCmd = connection.CreateCommand();
        insertExtRefCmd.Transaction = transaction;
        insertExtRefCmd.CommandText = """
            INSERT INTO attack_external_references (stix_id, source_name, external_id, url, description)
            VALUES ($stixId, $sourceName, $extId, $url, $desc);
            """;
        var pRefStix = insertExtRefCmd.Parameters.Add("$stixId", SqliteType.Text);
        var pRefSource = insertExtRefCmd.Parameters.Add("$sourceName", SqliteType.Text);
        var pRefExt = insertExtRefCmd.Parameters.Add("$extId", SqliteType.Text);
        var pRefUrl = insertExtRefCmd.Parameters.Add("$url", SqliteType.Text);
        var pRefDesc = insertExtRefCmd.Parameters.Add("$desc", SqliteType.Text);
        await insertExtRefCmd.PrepareAsync(cancellationToken);

        await using var insertTacticCmd = connection.CreateCommand();
        insertTacticCmd.Transaction = transaction;
        insertTacticCmd.CommandText = """
            INSERT INTO attack_tactics (
                stix_id, external_id, shortname, name, description, url, is_revoked, is_deprecated, modified_at
            ) VALUES (
                $stixId, $extId, $shortName, $name, $desc, $url, $revoked, $deprecated, $modified
            );
            """;
        var pTacId = insertTacticCmd.Parameters.Add("$stixId", SqliteType.Text);
        var pTacExt = insertTacticCmd.Parameters.Add("$extId", SqliteType.Text);
        var pTacShort = insertTacticCmd.Parameters.Add("$shortName", SqliteType.Text);
        var pTacName = insertTacticCmd.Parameters.Add("$name", SqliteType.Text);
        var pTacDesc = insertTacticCmd.Parameters.Add("$desc", SqliteType.Text);
        var pTacUrl = insertTacticCmd.Parameters.Add("$url", SqliteType.Text);
        var pTacRev = insertTacticCmd.Parameters.Add("$revoked", SqliteType.Integer);
        var pTacDep = insertTacticCmd.Parameters.Add("$deprecated", SqliteType.Integer);
        var pTacMod = insertTacticCmd.Parameters.Add("$modified", SqliteType.Text);
        await insertTacticCmd.PrepareAsync(cancellationToken);

        await using var insertTechCmd = connection.CreateCommand();
        insertTechCmd.Transaction = transaction;
        insertTechCmd.CommandText = """
            INSERT INTO attack_techniques (
                stix_id, attack_id, name, description, is_subtechnique, parent_attack_id, parent_stix_id,
                tactics_json, platforms_json, data_sources_json, detection_text, url,
                is_revoked, is_deprecated, revoked_by_stix_id, modified_at
            ) VALUES (
                $stixId, $attackId, $name, $desc, $isSub, $parentId, $parentStix,
                $tactics, $platforms, $dataSources, $detection, $url,
                $revoked, $deprecated, $revokedBy, $modified
            );
            """;
        var pTechId = insertTechCmd.Parameters.Add("$stixId", SqliteType.Text);
        var pTechAttackId = insertTechCmd.Parameters.Add("$attackId", SqliteType.Text);
        var pTechName = insertTechCmd.Parameters.Add("$name", SqliteType.Text);
        var pTechDesc = insertTechCmd.Parameters.Add("$desc", SqliteType.Text);
        var pTechIsSub = insertTechCmd.Parameters.Add("$isSub", SqliteType.Integer);
        var pTechParentId = insertTechCmd.Parameters.Add("$parentId", SqliteType.Text);
        var pTechParentStix = insertTechCmd.Parameters.Add("$parentStix", SqliteType.Text);
        var pTechTactics = insertTechCmd.Parameters.Add("$tactics", SqliteType.Text);
        var pTechPlatforms = insertTechCmd.Parameters.Add("$platforms", SqliteType.Text);
        var pTechDataSources = insertTechCmd.Parameters.Add("$dataSources", SqliteType.Text);
        var pTechDetection = insertTechCmd.Parameters.Add("$detection", SqliteType.Text);
        var pTechUrl = insertTechCmd.Parameters.Add("$url", SqliteType.Text);
        var pTechRev = insertTechCmd.Parameters.Add("$revoked", SqliteType.Integer);
        var pTechDep = insertTechCmd.Parameters.Add("$deprecated", SqliteType.Integer);
        var pTechRevBy = insertTechCmd.Parameters.Add("$revokedBy", SqliteType.Text);
        var pTechMod = insertTechCmd.Parameters.Add("$modified", SqliteType.Text);
        await insertTechCmd.PrepareAsync(cancellationToken);

        await using var insertTechTacticCmd = connection.CreateCommand();
        insertTechTacticCmd.Transaction = transaction;
        insertTechTacticCmd.CommandText = """
            INSERT INTO attack_technique_tactics (technique_stix_id, tactic_shortname)
            VALUES ($techId, $tactic);
            """;
        var pTtTech = insertTechTacticCmd.Parameters.Add("$techId", SqliteType.Text);
        var pTtTac = insertTechTacticCmd.Parameters.Add("$tactic", SqliteType.Text);
        await insertTechTacticCmd.PrepareAsync(cancellationToken);

        SqliteCommand? insertFtsCmd = null;
        SqliteParameter? pFtsId = null, pFtsAttackId = null, pFtsName = null, pFtsDesc = null, pFtsTac = null, pFtsPlat = null, pFtsDet = null;
        if (fts5Enabled)
        {
            insertFtsCmd = connection.CreateCommand();
            insertFtsCmd.Transaction = transaction;
            insertFtsCmd.CommandText = """
                INSERT INTO attack_techniques_fts (stix_id, attack_id, name, description, tactics, platforms, detection_text)
                VALUES ($stixId, $attackId, $name, $desc, $tactics, $platforms, $detection);
                """;
            pFtsId = insertFtsCmd.Parameters.Add("$stixId", SqliteType.Text);
            pFtsAttackId = insertFtsCmd.Parameters.Add("$attackId", SqliteType.Text);
            pFtsName = insertFtsCmd.Parameters.Add("$name", SqliteType.Text);
            pFtsDesc = insertFtsCmd.Parameters.Add("$desc", SqliteType.Text);
            pFtsTac = insertFtsCmd.Parameters.Add("$tactics", SqliteType.Text);
            pFtsPlat = insertFtsCmd.Parameters.Add("$platforms", SqliteType.Text);
            pFtsDet = insertFtsCmd.Parameters.Add("$detection", SqliteType.Text);
            await insertFtsCmd.PrepareAsync(cancellationToken);
        }

        try
        {
            foreach (var obj in objects.Values)
            {
                cancellationToken.ThrowIfCancellationRequested();

                revokedByMap.TryGetValue(obj.StixId, out var revokedBy);
                var effectiveRevoked = obj.IsRevoked || !string.IsNullOrWhiteSpace(revokedBy);

                pObjId.Value = obj.StixId;
                pObjType.Value = obj.StixType;
                pObjExt.Value = (object?)obj.ExternalId ?? DBNull.Value;
                pObjName.Value = obj.Name;
                pObjDesc.Value = obj.Description;
                pObjSpec.Value = (object?)obj.SpecVersion ?? DBNull.Value;
                pObjMVer.Value = (object?)obj.XMitreVersion ?? DBNull.Value;
                pObjCreated.Value = (object?)obj.CreatedAt ?? DBNull.Value;
                pObjModified.Value = (object?)obj.ModifiedAt ?? DBNull.Value;
                pObjRev.Value = effectiveRevoked ? 1 : 0;
                pObjDep.Value = obj.IsDeprecated ? 1 : 0;
                pObjRevBy.Value = (object?)revokedBy ?? DBNull.Value;
                pObjDomains.Value = JsonSerializer.Serialize(obj.Domains);
                pObjPlatforms.Value = JsonSerializer.Serialize(obj.Platforms);
                pObjRaw.Value = obj.RawJson;
                pObjSync.Value = syncId;
                await insertObjCmd.ExecuteNonQueryAsync(cancellationToken);

                if (existingObjectIds.Contains(obj.StixId))
                    updatedCount++;
                else
                    importedCount++;

                foreach (var extRef in obj.ExternalReferences)
                {
                    pRefStix.Value = obj.StixId;
                    pRefSource.Value = extRef.SourceName;
                    pRefExt.Value = (object?)extRef.ExternalId ?? DBNull.Value;
                    pRefUrl.Value = (object?)extRef.Url ?? DBNull.Value;
                    pRefDesc.Value = (object?)extRef.Description ?? DBNull.Value;
                    await insertExtRefCmd.ExecuteNonQueryAsync(cancellationToken);
                }

                if (string.Equals(obj.StixType, "x-mitre-tactic", StringComparison.OrdinalIgnoreCase))
                {
                    pTacId.Value = obj.StixId;
                    pTacExt.Value = obj.ExternalId ?? obj.StixId;
                    pTacShort.Value = (obj.ShortName ?? obj.Name).Trim().ToLowerInvariant();
                    pTacName.Value = obj.Name;
                    pTacDesc.Value = obj.Description;
                    pTacUrl.Value = (object?)obj.PrimaryUrl ?? DBNull.Value;
                    pTacRev.Value = effectiveRevoked ? 1 : 0;
                    pTacDep.Value = obj.IsDeprecated ? 1 : 0;
                    pTacMod.Value = (object?)obj.ModifiedAt ?? DBNull.Value;
                    await insertTacticCmd.ExecuteNonQueryAsync(cancellationToken);
                }
                else if (string.Equals(obj.StixType, "attack-pattern", StringComparison.OrdinalIgnoreCase) &&
                         !string.IsNullOrWhiteSpace(obj.ExternalId))
                {
                    subtechniqueOfMap.TryGetValue(obj.StixId, out var parentStixId);
                    string? parentAttackId = null;
                    if (!string.IsNullOrWhiteSpace(parentStixId) &&
                        objects.TryGetValue(parentStixId, out var parentObj))
                    {
                        parentAttackId = parentObj.ExternalId;
                    }
                    else if (obj.IsSubtechnique && obj.ExternalId.Contains('.', StringComparison.Ordinal))
                    {
                        parentAttackId = obj.ExternalId.Split('.')[0];
                    }

                    var tacticsJson = JsonSerializer.Serialize(obj.Tactics);
                    var platformsJson = JsonSerializer.Serialize(obj.Platforms);
                    var dataSourcesJson = JsonSerializer.Serialize(obj.DataSources);

                    pTechId.Value = obj.StixId;
                    pTechAttackId.Value = obj.ExternalId;
                    pTechName.Value = obj.Name;
                    pTechDesc.Value = obj.Description;
                    pTechIsSub.Value = obj.IsSubtechnique ? 1 : 0;
                    pTechParentId.Value = (object?)parentAttackId ?? DBNull.Value;
                    pTechParentStix.Value = (object?)parentStixId ?? DBNull.Value;
                    pTechTactics.Value = tacticsJson;
                    pTechPlatforms.Value = platformsJson;
                    pTechDataSources.Value = dataSourcesJson;
                    pTechDetection.Value = (object?)obj.DetectionText ?? DBNull.Value;
                    pTechUrl.Value = (object?)obj.PrimaryUrl ?? DBNull.Value;
                    pTechRev.Value = effectiveRevoked ? 1 : 0;
                    pTechDep.Value = obj.IsDeprecated ? 1 : 0;
                    pTechRevBy.Value = (object?)revokedBy ?? DBNull.Value;
                    pTechMod.Value = (object?)obj.ModifiedAt ?? DBNull.Value;
                    await insertTechCmd.ExecuteNonQueryAsync(cancellationToken);

                    foreach (var tactic in obj.Tactics.Distinct(StringComparer.OrdinalIgnoreCase))
                    {
                        pTtTech.Value = obj.StixId;
                        pTtTac.Value = tactic.Trim().ToLowerInvariant();
                        await insertTechTacticCmd.ExecuteNonQueryAsync(cancellationToken);
                    }

                    if (insertFtsCmd is not null)
                    {
                        pFtsId!.Value = obj.StixId;
                        pFtsAttackId!.Value = obj.ExternalId;
                        pFtsName!.Value = obj.Name;
                        pFtsDesc!.Value = obj.Description;
                        pFtsTac!.Value = string.Join(" ", obj.Tactics);
                        pFtsPlat!.Value = string.Join(" ", obj.Platforms);
                        pFtsDet!.Value = obj.DetectionText ?? string.Empty;
                        await insertFtsCmd.ExecuteNonQueryAsync(cancellationToken);
                    }
                }
            }
        }
        finally
        {
            if (insertFtsCmd is not null)
                await insertFtsCmd.DisposeAsync();
        }

        await using var insertRelCmd = connection.CreateCommand();
        insertRelCmd.Transaction = transaction;
        insertRelCmd.CommandText = """
            INSERT INTO attack_relationships (
                stix_id, relationship_type, source_ref, target_ref, description,
                created_at, modified_at, is_revoked, is_deprecated, source_sync_id
            ) VALUES (
                $stixId, $relType, $src, $tgt, $desc,
                $created, $modified, $revoked, $deprecated, $syncId
            );
            """;
        var pRelId = insertRelCmd.Parameters.Add("$stixId", SqliteType.Text);
        var pRelType = insertRelCmd.Parameters.Add("$relType", SqliteType.Text);
        var pRelSrc = insertRelCmd.Parameters.Add("$src", SqliteType.Text);
        var pRelTgt = insertRelCmd.Parameters.Add("$tgt", SqliteType.Text);
        var pRelDesc = insertRelCmd.Parameters.Add("$desc", SqliteType.Text);
        var pRelCreated = insertRelCmd.Parameters.Add("$created", SqliteType.Text);
        var pRelModified = insertRelCmd.Parameters.Add("$modified", SqliteType.Text);
        var pRelRev = insertRelCmd.Parameters.Add("$revoked", SqliteType.Integer);
        var pRelDep = insertRelCmd.Parameters.Add("$deprecated", SqliteType.Integer);
        var pRelSync = insertRelCmd.Parameters.Add("$syncId", SqliteType.Text);
        await insertRelCmd.PrepareAsync(cancellationToken);

        foreach (var rel in relationships.Values)
        {
            cancellationToken.ThrowIfCancellationRequested();
            pRelId.Value = rel.StixId;
            pRelType.Value = rel.RelationshipType;
            pRelSrc.Value = rel.SourceRef;
            pRelTgt.Value = rel.TargetRef;
            pRelDesc.Value = (object?)rel.Description ?? DBNull.Value;
            pRelCreated.Value = (object?)rel.CreatedAt ?? DBNull.Value;
            pRelModified.Value = (object?)rel.ModifiedAt ?? DBNull.Value;
            pRelRev.Value = rel.IsRevoked ? 1 : 0;
            pRelDep.Value = rel.IsDeprecated ? 1 : 0;
            pRelSync.Value = syncId;
            await insertRelCmd.ExecuteNonQueryAsync(cancellationToken);

            if (existingRelationshipIds.Contains(rel.StixId))
                updatedCount++;
            else
                importedCount++;
        }

        if (errors.Count > 0)
        {
            await ThreatIntelSqliteStore.InsertImportErrorsAsync(connection, transaction, errors, cancellationToken);
        }

        await ThreatIntelSqliteStore.UpsertDataSourceAsync(
            connection,
            transaction,
            new DataSourceRecord(
                SourceKey: SourceKey,
                DisplayName: DisplayName,
                SourcePath: fullPath,
                Version: validation.SourceVersion,
                SourceDate: validation.SourceDate,
                Fingerprint: validation.Fingerprint,
                RecordCount: objects.Count + relationships.Count,
                LastSyncedAt: DateTimeOffset.UtcNow,
                LastSyncId: syncId),
            cancellationToken);

        return new ImportExecutionStats(
            TotalScanned: totalScanned,
            ImportedCount: importedCount,
            UpdatedCount: updatedCount,
            SkippedCount: skipped,
            RejectedCount: rejected,
            Warnings: warnings,
            Errors: errors);
    }

    private static async Task<HashSet<string>> LoadExistingKeysAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        string sql,
        CancellationToken cancellationToken)
    {
        var keys = new HashSet<string>(StringComparer.Ordinal);
        await using var cmd = connection.CreateCommand();
        cmd.Transaction = transaction;
        cmd.CommandText = sql;
        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
            keys.Add(reader.GetString(0));
        return keys;
    }

    private static async Task ExecuteSqlAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        string sql,
        CancellationToken cancellationToken)
    {
        await using var cmd = connection.CreateCommand();
        cmd.Transaction = transaction;
        cmd.CommandText = sql;
        await cmd.ExecuteNonQueryAsync(cancellationToken);
    }

    private static IReadOnlyList<AttackExternalReferenceRecord> ParseExternalReferences(JsonElement element)
    {
        if (!element.TryGetProperty("external_references", out var arr) || arr.ValueKind != JsonValueKind.Array)
            return Array.Empty<AttackExternalReferenceRecord>();

        var list = new List<AttackExternalReferenceRecord>();
        foreach (var item in arr.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object)
                continue;

            var sourceName = GetString(item, "source_name");
            if (string.IsNullOrWhiteSpace(sourceName))
                continue;

            list.Add(new AttackExternalReferenceRecord(
                SourceName: sourceName,
                ExternalId: GetString(item, "external_id"),
                Url: GetString(item, "url"),
                Description: GetString(item, "description")));
        }

        return list;
    }

    private static IReadOnlyList<string> ParseKillChainTactics(JsonElement element)
    {
        if (!element.TryGetProperty("kill_chain_phases", out var arr) || arr.ValueKind != JsonValueKind.Array)
            return Array.Empty<string>();

        var list = new List<string>();
        foreach (var item in arr.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object)
                continue;

            var kc = GetString(item, "kill_chain_name");
            var phase = GetString(item, "phase_name");
            if (string.Equals(kc, "mitre-attack", StringComparison.OrdinalIgnoreCase) &&
                !string.IsNullOrWhiteSpace(phase))
            {
                list.Add(phase.Trim().ToLowerInvariant());
            }
        }

        return list;
    }

    private static IReadOnlyList<string> GetStringArray(JsonElement element, string property)
    {
        if (!element.TryGetProperty(property, out var arr) || arr.ValueKind != JsonValueKind.Array)
            return Array.Empty<string>();

        var list = new List<string>();
        foreach (var item in arr.EnumerateArray())
        {
            if (item.ValueKind == JsonValueKind.String)
            {
                var val = item.GetString();
                if (!string.IsNullOrWhiteSpace(val))
                    list.Add(val);
            }
        }

        return list;
    }

    private static string? GetString(JsonElement element, string property)
    {
        if (!element.TryGetProperty(property, out var prop) || prop.ValueKind != JsonValueKind.String)
            return null;
        return prop.GetString();
    }

    private static bool GetBool(JsonElement element, string property)
    {
        return element.TryGetProperty(property, out var prop) && prop.ValueKind == JsonValueKind.True;
    }

    private static DateTimeOffset? ParseTimestamp(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return null;

        return DateTimeOffset.TryParse(
            value,
            CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
            out var dto)
            ? dto
            : null;
    }

    private sealed record ParsedStixObject(
        string StixId,
        string StixType,
        string? ExternalId,
        string? PrimaryUrl,
        string Name,
        string Description,
        string? SpecVersion,
        string? XMitreVersion,
        string? CreatedAt,
        string? ModifiedAt,
        bool IsRevoked,
        bool IsDeprecated,
        string? ShortName,
        bool IsSubtechnique,
        string? DetectionText,
        IReadOnlyList<string> Domains,
        IReadOnlyList<string> Platforms,
        IReadOnlyList<string> DataSources,
        IReadOnlyList<string> Tactics,
        IReadOnlyList<AttackExternalReferenceRecord> ExternalReferences,
        string RawJson);

    private sealed record ParsedRelationship(
        string StixId,
        string RelationshipType,
        string SourceRef,
        string TargetRef,
        string? Description,
        string? CreatedAt,
        string? ModifiedAt,
        bool IsRevoked,
        bool IsDeprecated);
}

internal sealed record ImportExecutionStats(
    int TotalScanned,
    int ImportedCount,
    int UpdatedCount,
    int SkippedCount,
    int RejectedCount,
    IReadOnlyList<string> Warnings,
    IReadOnlyList<ImportErrorRecord> Errors);
