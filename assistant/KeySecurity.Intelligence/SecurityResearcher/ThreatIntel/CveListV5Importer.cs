using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading.Channels;
using Microsoft.Data.Sqlite;

namespace KeySecurity.Intelligence.SecurityResearcher.ThreatIntel;

/// <summary>
/// Importateur tolérant aux fautes et haute performance pour CVE List V5 (CNA + ADP).
/// </summary>
public sealed partial class CveListV5Importer
{
    public const string SourceKey = "cve-list-v5";
    public const string DisplayName = "CVE List V5";

    [GeneratedRegex(@"^CVE-\d{4}-\d{4,}$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CveIdRegex();

    [GeneratedRegex(@"CWE-\d+", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CweIdRegex();

    public async Task<SourceValidationResult> ValidateSourceAsync(
        string extractedRootPath,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (string.IsNullOrWhiteSpace(extractedRootPath))
        {
            return new SourceValidationResult(
                false, SourceKey, null, null, null, 0, Array.Empty<string>(),
                "Le répertoire des fichiers CVE List V5 extraits est vide.");
        }

        var fullPath = Path.GetFullPath(extractedRootPath);
        if (!Directory.Exists(fullPath))
        {
            return new SourceValidationResult(
                false, SourceKey, null, null, null, 0, Array.Empty<string>(),
                $"Le répertoire CVE List V5 est introuvable : '{fullPath}'.");
        }

        DateTimeOffset? sourceDate = null;
        string? deltaHash = null;
        var warnings = new List<string>();

        var deltaCandidate = FindDeltaFile(fullPath);
        if (deltaCandidate is not null)
        {
            try
            {
                await using var hashStream = File.OpenRead(deltaCandidate);
                deltaHash = Convert.ToHexStringLower(await SHA256.HashDataAsync(hashStream, cancellationToken));

                await using var jsonStream = File.OpenRead(deltaCandidate);
                using var doc = await JsonDocument.ParseAsync(jsonStream, cancellationToken: cancellationToken);
                if (doc.RootElement.ValueKind == JsonValueKind.Object &&
                    doc.RootElement.TryGetProperty("fetchTime", out var fetchProp))
                {
                    sourceDate = ParseTimestamp(fetchProp.GetString());
                }
            }
            catch (Exception ex) when (ex is IOException or JsonException)
            {
                warnings.Add($"Impossible de lire les métadonnées delta.json : {ex.Message}");
            }
        }

        var totalJsonCount = 0;
        var cveFileCount = 0;
        string? sampleDataVersion = null;
        var foundValidSample = false;

        foreach (var file in Directory.EnumerateFiles(fullPath, "*.json", SearchOption.AllDirectories))
        {
            cancellationToken.ThrowIfCancellationRequested();
            totalJsonCount++;

            var fileName = Path.GetFileName(file);
            if (!fileName.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase))
                continue;

            cveFileCount++;

            if (!foundValidSample && cveFileCount <= 20)
            {
                var sample = await TryParseFileAsync(file, cancellationToken);
                if (sample.OutcomeKind == ParseOutcomeKind.Parsed && sample.Record is not null)
                {
                    foundValidSample = true;
                    sampleDataVersion = sample.Record.DataVersion;
                }
            }
        }

        if (totalJsonCount == 0)
        {
            return new SourceValidationResult(
                false, SourceKey, null, sourceDate, deltaHash, 0, warnings,
                $"Aucun fichier JSON trouvé dans '{fullPath}'.");
        }

        if (!foundValidSample)
        {
            return new SourceValidationResult(
                false, SourceKey, sampleDataVersion, sourceDate, deltaHash, cveFileCount, warnings,
                $"Aucun fichier CVE List V5 valide trouvé dans '{fullPath}' ({totalJsonCount} fichier(s) JSON analysé(s)).");
        }

        var versionLabel = !string.IsNullOrWhiteSpace(sampleDataVersion)
            ? $"CVE List V5 (schema {sampleDataVersion})"
            : "CVE List V5";

        var fingerprintInput = $"{fullPath}|{totalJsonCount}|{cveFileCount}|{sourceDate?.ToString("O")}|{deltaHash}";
        var fingerprint = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(fingerprintInput)));

        return new SourceValidationResult(
            true, SourceKey, versionLabel, sourceDate, fingerprint, cveFileCount, warnings);
    }

    internal async Task<ImportExecutionStats> ImportWithinTransactionAsync(
        string extractedRootPath,
        SourceValidationResult validation,
        string syncId,
        SqliteConnection connection,
        SqliteTransaction transaction,
        bool fts5Enabled,
        CancellationToken cancellationToken)
    {
        var fullPath = Path.GetFullPath(extractedRootPath);
        var existingCveIds = await LoadExistingCveIdsAsync(connection, transaction, cancellationToken);

        await ExecuteSqlAsync(connection, transaction, """
            DELETE FROM cve_weaknesses;
            DELETE FROM cve_references;
            DELETE FROM cve_affected_products;
            DELETE FROM cve_descriptions;
            DELETE FROM cve_records;
            """, cancellationToken);

        if (fts5Enabled)
        {
            await ExecuteSqlAsync(connection, transaction, "DELETE FROM cve_records_fts;", cancellationToken);
        }

        var channel = Channel.CreateBounded<CveParseOutcome>(new BoundedChannelOptions(2048)
        {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.Wait
        });

        var fileQueue = Channel.CreateBounded<string>(new BoundedChannelOptions(4096)
        {
            SingleWriter = true,
            SingleReader = false,
            FullMode = BoundedChannelFullMode.Wait
        });

        var enumeratorTask = Task.Run(async () =>
        {
            try
            {
                foreach (var file in Directory.EnumerateFiles(fullPath, "*.json", SearchOption.AllDirectories))
                {
                    await fileQueue.Writer.WriteAsync(file, cancellationToken);
                }
                fileQueue.Writer.Complete();
            }
            catch (Exception ex)
            {
                fileQueue.Writer.TryComplete(ex);
                throw;
            }
        }, cancellationToken);

        var workerCount = Math.Clamp(Environment.ProcessorCount, 2, 8);
        var workers = Enumerable.Range(0, workerCount).Select(_ => Task.Run(async () =>
        {
            await foreach (var filePath in fileQueue.Reader.ReadAllAsync(cancellationToken))
            {
                var outcome = await TryParseFileAsync(filePath, cancellationToken);
                await channel.Writer.WriteAsync(outcome, cancellationToken);
            }
        }, cancellationToken)).ToArray();

        _ = Task.WhenAll(workers).ContinueWith(t =>
        {
            if (t.IsFaulted)
                channel.Writer.TryComplete(t.Exception);
            else if (t.IsCanceled)
                channel.Writer.TryComplete(new OperationCanceledException(cancellationToken));
            else
                channel.Writer.TryComplete();
        }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);

        var totalScanned = 0;
        var importedCount = 0;
        var updatedCount = 0;
        var skippedCount = 0;
        var rejectedCount = 0;
        var warnings = new List<string>();
        var errors = new List<ImportErrorRecord>();
        var seenCveIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        await using var insertCveCmd = connection.CreateCommand();
        insertCveCmd.Transaction = transaction;
        insertCveCmd.CommandText = """
            INSERT INTO cve_records (
                cve_id, data_type, data_version, state, assigner_org_id, assigner_short_name,
                date_reserved, date_published, date_updated, title, primary_description,
                highest_cvss_score, highest_severity, source_file_path, source_sync_id
            ) VALUES (
                $cveId, $dataType, $dataVersion, $state, $orgId, $shortName,
                $reserved, $published, $updated, $title, $primaryDesc,
                $cvss, $severity, $filePath, $syncId
            );
            """;
        var pCveId = insertCveCmd.Parameters.Add("$cveId", SqliteType.Text);
        var pDataType = insertCveCmd.Parameters.Add("$dataType", SqliteType.Text);
        var pDataVer = insertCveCmd.Parameters.Add("$dataVersion", SqliteType.Text);
        var pState = insertCveCmd.Parameters.Add("$state", SqliteType.Text);
        var pOrgId = insertCveCmd.Parameters.Add("$orgId", SqliteType.Text);
        var pShortName = insertCveCmd.Parameters.Add("$shortName", SqliteType.Text);
        var pReserved = insertCveCmd.Parameters.Add("$reserved", SqliteType.Text);
        var pPublished = insertCveCmd.Parameters.Add("$published", SqliteType.Text);
        var pUpdated = insertCveCmd.Parameters.Add("$updated", SqliteType.Text);
        var pTitle = insertCveCmd.Parameters.Add("$title", SqliteType.Text);
        var pPrimaryDesc = insertCveCmd.Parameters.Add("$primaryDesc", SqliteType.Text);
        var pCvss = insertCveCmd.Parameters.Add("$cvss", SqliteType.Real);
        var pSeverity = insertCveCmd.Parameters.Add("$severity", SqliteType.Text);
        var pFilePath = insertCveCmd.Parameters.Add("$filePath", SqliteType.Text);
        var pSyncId = insertCveCmd.Parameters.Add("$syncId", SqliteType.Text);
        await insertCveCmd.PrepareAsync(cancellationToken);

        await using var insertDescCmd = connection.CreateCommand();
        insertDescCmd.Transaction = transaction;
        insertDescCmd.CommandText = """
            INSERT INTO cve_descriptions (cve_id, container_source, lang, value)
            VALUES ($cveId, $container, $lang, $value);
            """;
        var pDescCve = insertDescCmd.Parameters.Add("$cveId", SqliteType.Text);
        var pDescCont = insertDescCmd.Parameters.Add("$container", SqliteType.Text);
        var pDescLang = insertDescCmd.Parameters.Add("$lang", SqliteType.Text);
        var pDescVal = insertDescCmd.Parameters.Add("$value", SqliteType.Text);
        await insertDescCmd.PrepareAsync(cancellationToken);

        await using var insertProdCmd = connection.CreateCommand();
        insertProdCmd.Transaction = transaction;
        insertProdCmd.CommandText = """
            INSERT INTO cve_affected_products (
                cve_id, container_source, vendor, product, package_name,
                vendor_normalized, product_normalized, package_normalized,
                default_status, versions_json, platforms_json, cpes_json
            ) VALUES (
                $cveId, $container, $vendor, $product, $pkg,
                $vendorNorm, $productNorm, $pkgNorm,
                $defaultStatus, $versions, $platforms, $cpes
            );
            """;
        var pProdCve = insertProdCmd.Parameters.Add("$cveId", SqliteType.Text);
        var pProdCont = insertProdCmd.Parameters.Add("$container", SqliteType.Text);
        var pProdVendor = insertProdCmd.Parameters.Add("$vendor", SqliteType.Text);
        var pProdProduct = insertProdCmd.Parameters.Add("$product", SqliteType.Text);
        var pProdPkg = insertProdCmd.Parameters.Add("$pkg", SqliteType.Text);
        var pProdVendorNorm = insertProdCmd.Parameters.Add("$vendorNorm", SqliteType.Text);
        var pProdProductNorm = insertProdCmd.Parameters.Add("$productNorm", SqliteType.Text);
        var pProdPkgNorm = insertProdCmd.Parameters.Add("$pkgNorm", SqliteType.Text);
        var pProdDefault = insertProdCmd.Parameters.Add("$defaultStatus", SqliteType.Text);
        var pProdVersions = insertProdCmd.Parameters.Add("$versions", SqliteType.Text);
        var pProdPlatforms = insertProdCmd.Parameters.Add("$platforms", SqliteType.Text);
        var pProdCpes = insertProdCmd.Parameters.Add("$cpes", SqliteType.Text);
        await insertProdCmd.PrepareAsync(cancellationToken);

        await using var insertRefCmd = connection.CreateCommand();
        insertRefCmd.Transaction = transaction;
        insertRefCmd.CommandText = """
            INSERT INTO cve_references (cve_id, container_source, url, name, tags_json)
            VALUES ($cveId, $container, $url, $name, $tags);
            """;
        var pRefCve = insertRefCmd.Parameters.Add("$cveId", SqliteType.Text);
        var pRefCont = insertRefCmd.Parameters.Add("$container", SqliteType.Text);
        var pRefUrl = insertRefCmd.Parameters.Add("$url", SqliteType.Text);
        var pRefName = insertRefCmd.Parameters.Add("$name", SqliteType.Text);
        var pRefTags = insertRefCmd.Parameters.Add("$tags", SqliteType.Text);
        await insertRefCmd.PrepareAsync(cancellationToken);

        await using var insertWeakCmd = connection.CreateCommand();
        insertWeakCmd.Transaction = transaction;
        insertWeakCmd.CommandText = """
            INSERT INTO cve_weaknesses (cve_id, container_source, cwe_id, description, lang)
            VALUES ($cveId, $container, $cweId, $desc, $lang);
            """;
        var pWeakCve = insertWeakCmd.Parameters.Add("$cveId", SqliteType.Text);
        var pWeakCont = insertWeakCmd.Parameters.Add("$container", SqliteType.Text);
        var pWeakId = insertWeakCmd.Parameters.Add("$cweId", SqliteType.Text);
        var pWeakDesc = insertWeakCmd.Parameters.Add("$desc", SqliteType.Text);
        var pWeakLang = insertWeakCmd.Parameters.Add("$lang", SqliteType.Text);
        await insertWeakCmd.PrepareAsync(cancellationToken);

        SqliteCommand? insertFtsCmd = null;
        SqliteParameter? pFtsCve = null, pFtsTitle = null, pFtsDesc = null, pFtsAff = null, pFtsCwe = null;
        if (fts5Enabled)
        {
            insertFtsCmd = connection.CreateCommand();
            insertFtsCmd.Transaction = transaction;
            insertFtsCmd.CommandText = """
                INSERT INTO cve_records_fts (cve_id, title, primary_description, affected_summary, cwe_summary)
                VALUES ($cveId, $title, $desc, $affected, $cwe);
                """;
            pFtsCve = insertFtsCmd.Parameters.Add("$cveId", SqliteType.Text);
            pFtsTitle = insertFtsCmd.Parameters.Add("$title", SqliteType.Text);
            pFtsDesc = insertFtsCmd.Parameters.Add("$desc", SqliteType.Text);
            pFtsAff = insertFtsCmd.Parameters.Add("$affected", SqliteType.Text);
            pFtsCwe = insertFtsCmd.Parameters.Add("$cwe", SqliteType.Text);
            await insertFtsCmd.PrepareAsync(cancellationToken);
        }

        try
        {
            await foreach (var outcome in channel.Reader.ReadAllAsync(cancellationToken))
            {
                cancellationToken.ThrowIfCancellationRequested();
                totalScanned++;

                if (outcome.OutcomeKind == ParseOutcomeKind.SkippedNonCveMetadata)
                {
                    skippedCount++;
                    if (warnings.Count < 50 && !string.IsNullOrWhiteSpace(outcome.Message))
                        warnings.Add(outcome.Message);
                    continue;
                }

                if (outcome.OutcomeKind == ParseOutcomeKind.Rejected || outcome.Record is null)
                {
                    rejectedCount++;
                    errors.Add(new ImportErrorRecord(
                        0, syncId, SourceKey, outcome.CveId, outcome.FilePath,
                        outcome.ErrorType ?? "InvalidCveFile",
                        outcome.Message ?? "Fichier CVE invalide.",
                        DateTimeOffset.UtcNow));
                    continue;
                }

                var rec = outcome.Record;
                if (!seenCveIds.Add(rec.CveId))
                {
                    skippedCount++;
                    if (warnings.Count < 50)
                        warnings.Add($"Doublon CVE ignoré lors de l'import : {rec.CveId} ({rec.SourceFilePath}).");
                    continue;
                }

                pCveId.Value = rec.CveId;
                pDataType.Value = rec.DataType;
                pDataVer.Value = rec.DataVersion;
                pState.Value = rec.State;
                pOrgId.Value = (object?)rec.AssignerOrgId ?? DBNull.Value;
                pShortName.Value = (object?)rec.AssignerShortName ?? DBNull.Value;
                pReserved.Value = (object?)rec.DateReserved ?? DBNull.Value;
                pPublished.Value = (object?)rec.DatePublished ?? DBNull.Value;
                pUpdated.Value = (object?)rec.DateUpdated ?? DBNull.Value;
                pTitle.Value = (object?)rec.Title ?? DBNull.Value;
                pPrimaryDesc.Value = rec.PrimaryDescription;
                pCvss.Value = rec.HighestCvssScore.HasValue ? rec.HighestCvssScore.Value : DBNull.Value;
                pSeverity.Value = (object?)rec.HighestSeverity ?? DBNull.Value;
                pFilePath.Value = rec.SourceFilePath;
                pSyncId.Value = syncId;
                await insertCveCmd.ExecuteNonQueryAsync(cancellationToken);

                if (existingCveIds.Contains(rec.CveId))
                    updatedCount++;
                else
                    importedCount++;

                foreach (var desc in rec.Descriptions)
                {
                    pDescCve.Value = rec.CveId;
                    pDescCont.Value = desc.ContainerSource;
                    pDescLang.Value = desc.Lang;
                    pDescVal.Value = desc.Value;
                    await insertDescCmd.ExecuteNonQueryAsync(cancellationToken);
                }

                foreach (var prod in rec.AffectedProducts)
                {
                    pProdCve.Value = rec.CveId;
                    pProdCont.Value = prod.ContainerSource;
                    pProdVendor.Value = (object?)prod.Vendor ?? DBNull.Value;
                    pProdProduct.Value = (object?)prod.Product ?? DBNull.Value;
                    pProdPkg.Value = (object?)prod.PackageName ?? DBNull.Value;
                    pProdVendorNorm.Value = prod.Vendor is null ? DBNull.Value : ThreatIntelSqliteStore.NormalizeToken(prod.Vendor);
                    pProdProductNorm.Value = prod.Product is null ? DBNull.Value : ThreatIntelSqliteStore.NormalizeToken(prod.Product);
                    pProdPkgNorm.Value = prod.PackageName is null ? DBNull.Value : ThreatIntelSqliteStore.NormalizeToken(prod.PackageName);
                    pProdDefault.Value = (object?)prod.DefaultStatus ?? DBNull.Value;
                    pProdVersions.Value = (object?)prod.VersionsJson ?? DBNull.Value;
                    pProdPlatforms.Value = (object?)prod.PlatformsJson ?? DBNull.Value;
                    pProdCpes.Value = (object?)prod.CpesJson ?? DBNull.Value;
                    await insertProdCmd.ExecuteNonQueryAsync(cancellationToken);
                }

                foreach (var reference in rec.References)
                {
                    pRefCve.Value = rec.CveId;
                    pRefCont.Value = reference.ContainerSource;
                    pRefUrl.Value = reference.Url;
                    pRefName.Value = (object?)reference.Name ?? DBNull.Value;
                    pRefTags.Value = (object?)reference.TagsJson ?? DBNull.Value;
                    await insertRefCmd.ExecuteNonQueryAsync(cancellationToken);
                }

                foreach (var weakness in rec.Weaknesses)
                {
                    pWeakCve.Value = rec.CveId;
                    pWeakCont.Value = weakness.ContainerSource;
                    pWeakId.Value = (object?)weakness.CweId ?? DBNull.Value;
                    pWeakDesc.Value = weakness.Description;
                    pWeakLang.Value = (object?)weakness.Lang ?? DBNull.Value;
                    await insertWeakCmd.ExecuteNonQueryAsync(cancellationToken);
                }

                if (insertFtsCmd is not null)
                {
                    pFtsCve!.Value = rec.CveId;
                    pFtsTitle!.Value = rec.Title ?? string.Empty;
                    pFtsDesc!.Value = rec.PrimaryDescription;
                    pFtsAff!.Value = rec.AffectedSummary;
                    pFtsCwe!.Value = rec.CweSummary;
                    await insertFtsCmd.ExecuteNonQueryAsync(cancellationToken);
                }
            }

            await enumeratorTask;
        }
        finally
        {
            if (insertFtsCmd is not null)
                await insertFtsCmd.DisposeAsync();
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
                RecordCount: importedCount + updatedCount,
                LastSyncedAt: DateTimeOffset.UtcNow,
                LastSyncId: syncId),
            cancellationToken);

        return new ImportExecutionStats(
            TotalScanned: totalScanned,
            ImportedCount: importedCount,
            UpdatedCount: updatedCount,
            SkippedCount: skippedCount,
            RejectedCount: rejectedCount,
            Warnings: warnings,
            Errors: errors);
    }

    private static async Task<CveParseOutcome> TryParseFileAsync(
        string filePath,
        CancellationToken cancellationToken)
    {
        var fileName = Path.GetFileName(filePath);
        if (!fileName.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase))
        {
            return new CveParseOutcome(
                ParseOutcomeKind.SkippedNonCveMetadata,
                filePath,
                null,
                null,
                $"Fichier de métadonnées non-CVE ignoré : {fileName}",
                null);
        }

        try
        {
            await using var stream = File.OpenRead(filePath);
            using var doc = await JsonDocument.ParseAsync(stream, cancellationToken: cancellationToken);
            var root = doc.RootElement;

            if (root.ValueKind != JsonValueKind.Object)
            {
                return Rejected(filePath, null, "InvalidRoot", "La racine JSON n'est pas un objet.");
            }

            var dataType = GetString(root, "dataType");
            if (!string.Equals(dataType, "CVE_RECORD", StringComparison.OrdinalIgnoreCase))
            {
                return Rejected(filePath, null, "InvalidDataType", $"dataType invalide : '{dataType ?? "null"}'.");
            }

            var dataVersion = GetString(root, "dataVersion") ?? "5.0";

            if (!root.TryGetProperty("cveMetadata", out var meta) || meta.ValueKind != JsonValueKind.Object)
            {
                return Rejected(filePath, null, "MissingCveMetadata", "Section 'cveMetadata' absente.");
            }

            var cveId = GetString(meta, "cveId")?.Trim().ToUpperInvariant();
            if (string.IsNullOrWhiteSpace(cveId) || !CveIdRegex().IsMatch(cveId))
            {
                return Rejected(filePath, cveId, "InvalidCveId", $"Identifiant CVE invalide : '{cveId ?? "null"}'.");
            }

            var state = GetString(meta, "state")?.Trim().ToUpperInvariant() ?? "UNKNOWN";
            var assignerOrgId = GetString(meta, "assignerOrgId");
            var assignerShortName = GetString(meta, "assignerShortName");
            var dateReserved = GetString(meta, "dateReserved");
            var datePublished = GetString(meta, "datePublished");
            var dateUpdated = GetString(meta, "dateUpdated");

            string? title = null;
            var descriptions = new List<ParsedDescription>();
            var affected = new List<CveAffectedProductRecord>();
            var references = new List<CveReferenceRecord>();
            var weaknesses = new List<CveWeaknessRecord>();
            double? highestCvss = null;
            string? highestSeverity = null;

            if (root.TryGetProperty("containers", out var containers) && containers.ValueKind == JsonValueKind.Object)
            {
                if (containers.TryGetProperty("cna", out var cna) && cna.ValueKind == JsonValueKind.Object)
                {
                    ParseContainer(
                        cveId, "cna", cna,
                        ref title, descriptions, affected, references, weaknesses,
                        ref highestCvss, ref highestSeverity);
                }

                if (containers.TryGetProperty("adp", out var adpArray) && adpArray.ValueKind == JsonValueKind.Array)
                {
                    var idx = 0;
                    foreach (var adp in adpArray.EnumerateArray())
                    {
                        if (adp.ValueKind != JsonValueKind.Object)
                            continue;

                        var adpShort = adp.TryGetProperty("providerMetadata", out var pm) && pm.ValueKind == JsonValueKind.Object
                            ? GetString(pm, "shortName")
                            : null;
                        var sourceLabel = !string.IsNullOrWhiteSpace(adpShort)
                            ? $"adp:{adpShort.Trim()}"
                            : $"adp:{idx}";

                        ParseContainer(
                            cveId, sourceLabel, adp,
                            ref title, descriptions, affected, references, weaknesses,
                            ref highestCvss, ref highestSeverity);
                        idx++;
                    }
                }
            }

            var primaryDescription = SelectPrimaryDescription(descriptions);
            var affectedSummary = string.Join(" ",
                affected.SelectMany(a => new[] { a.Vendor, a.Product, a.PackageName })
                    .Where(s => !string.IsNullOrWhiteSpace(s))
                    .Distinct(StringComparer.OrdinalIgnoreCase));
            var cweSummary = string.Join(" ",
                weaknesses.Select(w => string.IsNullOrWhiteSpace(w.CweId) ? w.Description : $"{w.CweId} {w.Description}")
                    .Distinct(StringComparer.OrdinalIgnoreCase));

            var parsed = new ParsedCveRecord(
                CveId: cveId,
                DataType: dataType!,
                DataVersion: dataVersion,
                State: state,
                AssignerOrgId: assignerOrgId,
                AssignerShortName: assignerShortName,
                DateReserved: dateReserved,
                DatePublished: datePublished,
                DateUpdated: dateUpdated,
                Title: title,
                PrimaryDescription: primaryDescription,
                HighestCvssScore: highestCvss,
                HighestSeverity: highestSeverity,
                SourceFilePath: filePath,
                Descriptions: descriptions,
                AffectedProducts: affected,
                References: references,
                Weaknesses: weaknesses,
                AffectedSummary: affectedSummary,
                CweSummary: cweSummary);

            return new CveParseOutcome(ParseOutcomeKind.Parsed, filePath, cveId, null, null, parsed);
        }
        catch (JsonException ex)
        {
            return Rejected(filePath, null, "MalformedJson", $"JSON invalide : {ex.Message}");
        }
        catch (IOException ex)
        {
            return Rejected(filePath, null, "FileReadError", $"Erreur de lecture : {ex.Message}");
        }
    }

    private static void ParseContainer(
        string cveId,
        string containerSource,
        JsonElement container,
        ref string? title,
        List<ParsedDescription> descriptions,
        List<CveAffectedProductRecord> affected,
        List<CveReferenceRecord> references,
        List<CveWeaknessRecord> weaknesses,
        ref double? highestCvss,
        ref string? highestSeverity)
    {
        if (string.IsNullOrWhiteSpace(title))
            title = GetString(container, "title");

        if (container.TryGetProperty("descriptions", out var descArr) && descArr.ValueKind == JsonValueKind.Array)
        {
            foreach (var d in descArr.EnumerateArray())
            {
                if (d.ValueKind != JsonValueKind.Object)
                    continue;
                var val = GetString(d, "value");
                if (string.IsNullOrWhiteSpace(val))
                    continue;
                descriptions.Add(new ParsedDescription(containerSource, GetString(d, "lang") ?? "en", val));
            }
        }

        if (container.TryGetProperty("rejectedReasons", out var rejArr) && rejArr.ValueKind == JsonValueKind.Array)
        {
            foreach (var r in rejArr.EnumerateArray())
            {
                if (r.ValueKind != JsonValueKind.Object)
                    continue;
                var val = GetString(r, "value");
                if (string.IsNullOrWhiteSpace(val))
                    continue;
                descriptions.Add(new ParsedDescription(containerSource, GetString(r, "lang") ?? "en", val));
            }
        }

        if (container.TryGetProperty("affected", out var affArr) && affArr.ValueKind == JsonValueKind.Array)
        {
            foreach (var a in affArr.EnumerateArray())
            {
                if (a.ValueKind != JsonValueKind.Object)
                    continue;

                var vendor = GetString(a, "vendor");
                var product = GetString(a, "product");
                var pkg = GetString(a, "packageName");
                var defaultStatus = GetString(a, "defaultStatus");
                var versionsJson = a.TryGetProperty("versions", out var vProp) && vProp.ValueKind == JsonValueKind.Array
                    ? vProp.GetRawText()
                    : null;
                var platformsJson = a.TryGetProperty("platforms", out var pProp) && pProp.ValueKind == JsonValueKind.Array
                    ? pProp.GetRawText()
                    : null;
                var cpesJson = a.TryGetProperty("cpes", out var cProp) && cProp.ValueKind == JsonValueKind.Array
                    ? cProp.GetRawText()
                    : null;

                if (string.IsNullOrWhiteSpace(vendor) &&
                    string.IsNullOrWhiteSpace(product) &&
                    string.IsNullOrWhiteSpace(pkg))
                {
                    continue;
                }

                affected.Add(new CveAffectedProductRecord(
                    CveId: cveId,
                    ContainerSource: containerSource,
                    Vendor: vendor,
                    Product: product,
                    PackageName: pkg,
                    DefaultStatus: defaultStatus,
                    VersionsJson: versionsJson,
                    PlatformsJson: platformsJson,
                    CpesJson: cpesJson));
            }
        }

        if (container.TryGetProperty("references", out var refArr) && refArr.ValueKind == JsonValueKind.Array)
        {
            foreach (var r in refArr.EnumerateArray())
            {
                if (r.ValueKind != JsonValueKind.Object)
                    continue;
                var url = GetString(r, "url");
                if (string.IsNullOrWhiteSpace(url))
                    continue;
                var tagsJson = r.TryGetProperty("tags", out var tProp) && tProp.ValueKind == JsonValueKind.Array
                    ? tProp.GetRawText()
                    : null;
                references.Add(new CveReferenceRecord(
                    CveId: cveId,
                    ContainerSource: containerSource,
                    Url: url,
                    Name: GetString(r, "name"),
                    TagsJson: tagsJson));
            }
        }

        if (container.TryGetProperty("problemTypes", out var ptArr) && ptArr.ValueKind == JsonValueKind.Array)
        {
            foreach (var pt in ptArr.EnumerateArray())
            {
                if (pt.ValueKind != JsonValueKind.Object ||
                    !pt.TryGetProperty("descriptions", out var ptDesc) ||
                    ptDesc.ValueKind != JsonValueKind.Array)
                {
                    continue;
                }

                foreach (var wd in ptDesc.EnumerateArray())
                {
                    if (wd.ValueKind != JsonValueKind.Object)
                        continue;

                    var desc = GetString(wd, "description") ?? string.Empty;
                    var cweId = GetString(wd, "cweId");
                    if (string.IsNullOrWhiteSpace(cweId) && !string.IsNullOrWhiteSpace(desc))
                    {
                        var match = CweIdRegex().Match(desc);
                        if (match.Success)
                            cweId = match.Value.ToUpperInvariant();
                    }

                    if (string.IsNullOrWhiteSpace(cweId) && string.IsNullOrWhiteSpace(desc))
                        continue;

                    weaknesses.Add(new CveWeaknessRecord(
                        CveId: cveId,
                        ContainerSource: containerSource,
                        CweId: cweId?.Trim().ToUpperInvariant(),
                        Description: desc,
                        Lang: GetString(wd, "lang")));
                }
            }
        }

        if (container.TryGetProperty("metrics", out var metricsArr) && metricsArr.ValueKind == JsonValueKind.Array)
        {
            foreach (var m in metricsArr.EnumerateArray())
            {
                if (m.ValueKind != JsonValueKind.Object)
                    continue;

                foreach (var key in new[] { "cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0" })
                {
                    if (!m.TryGetProperty(key, out var cvssObj) || cvssObj.ValueKind != JsonValueKind.Object)
                        continue;

                    double? score = null;
                    if (cvssObj.TryGetProperty("baseScore", out var scoreProp) &&
                        scoreProp.ValueKind == JsonValueKind.Number &&
                        scoreProp.TryGetDouble(out var parsedScore))
                    {
                        score = parsedScore;
                    }

                    var sev = GetString(cvssObj, "baseSeverity")?.Trim().ToUpperInvariant();
                    if (string.IsNullOrWhiteSpace(sev) && score.HasValue)
                        sev = SeverityFromScore(score.Value);

                    if (score.HasValue && (!highestCvss.HasValue || score.Value > highestCvss.Value))
                    {
                        highestCvss = score.Value;
                        highestSeverity = sev;
                    }
                    else if (!highestCvss.HasValue && string.IsNullOrWhiteSpace(highestSeverity) && !string.IsNullOrWhiteSpace(sev))
                    {
                        highestSeverity = sev;
                    }
                }
            }
        }
    }

    private static string SelectPrimaryDescription(IReadOnlyList<ParsedDescription> descriptions)
    {
        if (descriptions.Count == 0)
            return string.Empty;

        var englishCna = descriptions.FirstOrDefault(d =>
            d.ContainerSource == "cna" &&
            d.Lang.StartsWith("en", StringComparison.OrdinalIgnoreCase));
        if (englishCna is not null)
            return englishCna.Value;

        var englishAny = descriptions.FirstOrDefault(d =>
            d.Lang.StartsWith("en", StringComparison.OrdinalIgnoreCase));
        return englishAny?.Value ?? descriptions[0].Value;
    }

    private static string SeverityFromScore(double score) =>
        score switch
        {
            >= 9.0 => "CRITICAL",
            >= 7.0 => "HIGH",
            >= 4.0 => "MEDIUM",
            > 0.0 => "LOW",
            _ => "NONE"
        };

    private static string? FindDeltaFile(string root)
    {
        var direct = Path.Combine(root, "delta.json");
        if (File.Exists(direct))
            return direct;

        var nested = Path.Combine(root, "cves", "delta.json");
        return File.Exists(nested) ? nested : null;
    }

    private static async Task<HashSet<string>> LoadExistingCveIdsAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        CancellationToken cancellationToken)
    {
        var existing = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        await using var cmd = connection.CreateCommand();
        cmd.Transaction = transaction;
        cmd.CommandText = "SELECT cve_id FROM cve_records;";
        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
            existing.Add(reader.GetString(0));
        return existing;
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

    private static CveParseOutcome Rejected(
        string filePath,
        string? cveId,
        string errorType,
        string message) =>
        new(ParseOutcomeKind.Rejected, filePath, cveId, errorType, message, null);

    private static string? GetString(JsonElement element, string property)
    {
        if (!element.TryGetProperty(property, out var prop) || prop.ValueKind != JsonValueKind.String)
            return null;
        return prop.GetString();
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

    private enum ParseOutcomeKind
    {
        Parsed,
        SkippedNonCveMetadata,
        Rejected
    }

    private sealed record ParsedDescription(string ContainerSource, string Lang, string Value);

    private sealed record ParsedCveRecord(
        string CveId,
        string DataType,
        string DataVersion,
        string State,
        string? AssignerOrgId,
        string? AssignerShortName,
        string? DateReserved,
        string? DatePublished,
        string? DateUpdated,
        string? Title,
        string PrimaryDescription,
        double? HighestCvssScore,
        string? HighestSeverity,
        string SourceFilePath,
        IReadOnlyList<ParsedDescription> Descriptions,
        IReadOnlyList<CveAffectedProductRecord> AffectedProducts,
        IReadOnlyList<CveReferenceRecord> References,
        IReadOnlyList<CveWeaknessRecord> Weaknesses,
        string AffectedSummary,
        string CweSummary);

    private sealed record CveParseOutcome(
        ParseOutcomeKind OutcomeKind,
        string FilePath,
        string? CveId,
        string? ErrorType,
        string? Message,
        ParsedCveRecord? Record);
}
