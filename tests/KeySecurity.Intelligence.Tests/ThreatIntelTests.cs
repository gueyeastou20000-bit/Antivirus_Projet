using KeySecurity.Intelligence.Core.Models;
using KeySecurity.Intelligence.ExplanationEngine;
using KeySecurity.Intelligence.SecurityResearcher;
using KeySecurity.Intelligence.SecurityResearcher.ThreatIntel;
using KeySecurity.Intelligence.SystemAudit;

namespace KeySecurity.Intelligence.Tests;

public sealed class ThreatIntelTests : IDisposable
{
    private readonly string _tempRoot = Directory.CreateTempSubdirectory("keysec-ti-tests-").FullName;

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempRoot))
                Directory.Delete(_tempRoot, recursive: true);
        }
        catch (IOException)
        {
        }
    }

    private string CreateDbPath(string name = "ThreatIntelligence.db") =>
        Path.Combine(_tempRoot, "db", name);

    private string WriteSampleMitreBundle(string fileName = "enterprise-attack-sample.json")
    {
        var path = Path.Combine(_tempRoot, "sources", fileName);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);

        const string json = """
        {
          "type": "bundle",
          "id": "bundle--11111111-1111-1111-1111-111111111111",
          "objects": [
            {
              "type": "x-mitre-collection",
              "id": "x-mitre-collection--1f5f1533-f617-4ca8-9ab4-6a02367fa019",
              "name": "Enterprise ATT&CK",
              "x_mitre_version": "20.1",
              "modified": "2026-11-05T15:11:27.678Z"
            },
            {
              "type": "x-mitre-tactic",
              "id": "x-mitre-tactic--exec",
              "name": "Execution",
              "description": "Adversary trying to run malicious code.",
              "x_mitre_shortname": "execution",
              "modified": "2025-04-25T14:45:32.408Z",
              "external_references": [
                { "source_name": "mitre-attack", "external_id": "TA0002", "url": "https://attack.mitre.org/tactics/TA0002" }
              ]
            },
            {
              "type": "attack-pattern",
              "id": "attack-pattern--t1059",
              "name": "Command and Scripting Interpreter",
              "description": "Adversaries may abuse command and script interpreters to execute commands.",
              "created": "2020-01-01T00:00:00.000Z",
              "modified": "2026-01-01T00:00:00.000Z",
              "revoked": false,
              "x_mitre_deprecated": false,
              "x_mitre_is_subtechnique": false,
              "x_mitre_platforms": ["Windows", "Linux"],
              "x_mitre_data_sources": ["Process: Process Creation"],
              "x_mitre_detection": "Monitor process execution and command-line arguments.",
              "kill_chain_phases": [
                { "kill_chain_name": "mitre-attack", "phase_name": "execution" }
              ],
              "external_references": [
                { "source_name": "mitre-attack", "external_id": "T1059", "url": "https://attack.mitre.org/techniques/T1059" }
              ]
            },
            {
              "type": "attack-pattern",
              "id": "attack-pattern--t1059-001",
              "name": "PowerShell",
              "description": "Adversaries may abuse PowerShell commands and scripts for execution.",
              "created": "2020-02-11T00:00:00.000Z",
              "modified": "2026-02-11T00:00:00.000Z",
              "revoked": false,
              "x_mitre_deprecated": false,
              "x_mitre_is_subtechnique": true,
              "x_mitre_platforms": ["Windows"],
              "x_mitre_data_sources": ["Script: Script Execution", "Command: Command Execution"],
              "x_mitre_detection": "Enable PowerShell Script Block Logging and inspect encoded commands.",
              "kill_chain_phases": [
                { "kill_chain_name": "mitre-attack", "phase_name": "execution" }
              ],
              "external_references": [
                { "source_name": "mitre-attack", "external_id": "T1059.001", "url": "https://attack.mitre.org/techniques/T1059/001" },
                { "source_name": "Microsoft PowerShell", "url": "https://learn.microsoft.com/powershell", "description": "Docs" }
              ]
            },
            {
              "type": "attack-pattern",
              "id": "attack-pattern--revoked-t1066",
              "name": "Indicator Removal from Tools",
              "description": "Legacy revoked technique.",
              "revoked": true,
              "x_mitre_is_subtechnique": false,
              "x_mitre_platforms": ["Windows"],
              "kill_chain_phases": [
                { "kill_chain_name": "mitre-attack", "phase_name": "defense-evasion" }
              ],
              "external_references": [
                { "source_name": "mitre-attack", "external_id": "T1066", "url": "https://attack.mitre.org/techniques/T1066" }
              ]
            },
            {
              "type": "attack-pattern",
              "id": "attack-pattern--deprecated-t1153",
              "name": "Source",
              "description": "Deprecated technique.",
              "x_mitre_deprecated": true,
              "x_mitre_is_subtechnique": false,
              "x_mitre_platforms": ["Linux"],
              "kill_chain_phases": [
                { "kill_chain_name": "mitre-attack", "phase_name": "execution" }
              ],
              "external_references": [
                { "source_name": "mitre-attack", "external_id": "T1153", "url": "https://attack.mitre.org/techniques/T1153" }
              ]
            },
            {
              "type": "course-of-action",
              "id": "course-of-action--m1042",
              "name": "Disable or Remove Feature or Program",
              "description": "Disable PowerShell v2 or restrict execution policies.",
              "external_references": [
                { "source_name": "mitre-attack", "external_id": "M1042", "url": "https://attack.mitre.org/mitigations/M1042" }
              ]
            },
            {
              "type": "relationship",
              "id": "relationship--sub-1059-001",
              "relationship_type": "subtechnique-of",
              "source_ref": "attack-pattern--t1059-001",
              "target_ref": "attack-pattern--t1059",
              "modified": "2026-01-01T00:00:00.000Z"
            },
            {
              "type": "relationship",
              "id": "relationship--mitigates-1059-001",
              "relationship_type": "mitigates",
              "source_ref": "course-of-action--m1042",
              "target_ref": "attack-pattern--t1059-001",
              "description": "Restrict PowerShell execution where unnecessary.",
              "modified": "2026-01-01T00:00:00.000Z"
            },
            {
              "type": "relationship",
              "id": "relationship--revoked-t1066",
              "relationship_type": "revoked-by",
              "source_ref": "attack-pattern--revoked-t1066",
              "target_ref": "attack-pattern--t1059",
              "modified": "2026-01-01T00:00:00.000Z"
            }
          ]
        }
        """;

        File.WriteAllText(path, json);
        return path;
    }

    private string WriteSampleCveDirectory(
        string folderName = "cve-sample",
        bool includeInvalidFiles = false,
        bool includeDuplicateCve = false)
    {
        var root = Path.Combine(_tempRoot, "sources", folderName);
        var year2025 = Path.Combine(root, "cves", "2025", "0xxx");
        var year1999 = Path.Combine(root, "cves", "1999", "0xxx");
        Directory.CreateDirectory(year2025);
        Directory.CreateDirectory(year1999);

        File.WriteAllText(Path.Combine(root, "cves", "delta.json"), """
        {
          "fetchTime": "2026-11-30T23:59:50.025Z",
          "numberOfChanges": 1,
          "new": []
        }
        """);

        File.WriteAllText(Path.Combine(year2025, "CVE-2025-0001.json"), """
        {
          "dataType": "CVE_RECORD",
          "dataVersion": "5.1",
          "cveMetadata": {
            "cveId": "CVE-2025-0001",
            "assignerOrgId": "455daabc-a392-441d-aa46-37d35189897c",
            "state": "PUBLISHED",
            "assignerShortName": "NCSC.ch",
            "dateReserved": "2024-10-09T13:49:52.061Z",
            "datePublished": "2025-02-17T09:29:49.551Z",
            "dateUpdated": "2025-02-18T19:31:29.625Z"
          },
          "containers": {
            "cna": {
              "title": "Abacus ERP arbitrary file read",
              "affected": [
                {
                  "defaultStatus": "unaffected",
                  "vendor": "Abacus Research AG",
                  "product": "Abacus",
                  "versions": [
                    { "version": "0", "lessThan": "2024.210.16036", "status": "affected", "versionType": "custom" },
                    { "version": "2024.210.16036", "status": "unaffected", "versionType": "custom" }
                  ]
                }
              ],
              "descriptions": [
                { "lang": "en", "value": "Abacus ERP allows authenticated arbitrary path traversal file read." }
              ],
              "problemTypes": [
                {
                  "descriptions": [
                    { "cweId": "CWE-36", "description": "CWE-36: Absolute Path Traversal", "lang": "en", "type": "CWE" }
                  ]
                }
              ],
              "metrics": [
                {
                  "cvssV3_1": { "baseScore": 6.5, "baseSeverity": "MEDIUM" }
                }
              ],
              "references": [
                { "url": "https://example.org/advisories/CVE-2025-0001" }
              ]
            },
            "adp": [
              {
                "providerMetadata": { "shortName": "CISA-ADP" },
                "problemTypes": [
                  {
                    "descriptions": [
                      { "cweId": "CWE-22", "description": "CWE-22 Improper Limitation of a Pathname", "lang": "en", "type": "CWE" }
                    ]
                  }
                ],
                "metrics": [
                  {
                    "cvssV3_1": { "baseScore": 8.1, "baseSeverity": "HIGH" }
                  }
                ],
                "references": [
                  { "url": "https://cisa.example.gov/vuln/CVE-2025-0001", "name": "CISA Enrichment" }
                ]
              }
            ]
          }
        }
        """);

        File.WriteAllText(Path.Combine(year2025, "CVE-2025-0002.json"), """
        {
          "dataType": "CVE_RECORD",
          "dataVersion": "5.2",
          "cveMetadata": {
            "cveId": "CVE-2025-0002",
            "state": "PUBLISHED",
            "assignerShortName": "OpenSSL",
            "datePublished": "2025-03-10T10:00:00.000Z"
          },
          "containers": {
            "cna": {
              "title": "OpenSSL TLS buffer over-read",
              "affected": [
                {
                  "vendor": "OpenSSL",
                  "product": "OpenSSL",
                  "versions": [
                    { "version": "3.0.0", "lessThanOrEqual": "3.0.15", "status": "affected", "versionType": "semver" }
                  ]
                }
              ],
              "descriptions": [
                { "lang": "en", "value": "Heap buffer over-read in OpenSSL TLS handshake parser." }
              ],
              "problemTypes": [
                {
                  "descriptions": [
                    { "cweId": "CWE-125", "description": "Out-of-bounds Read", "lang": "en", "type": "CWE" }
                  ]
                }
              ],
              "metrics": [
                {
                  "cvssV3_1": { "baseScore": 9.1, "baseSeverity": "CRITICAL" }
                }
              ],
              "references": [
                { "url": "https://openssl.example.org/secadv/20250310.txt" }
              ]
            }
          }
        }
        """);

        File.WriteAllText(Path.Combine(year1999, "CVE-1999-0020.json"), """
        {
          "dataType": "CVE_RECORD",
          "dataVersion": "5.0",
          "cveMetadata": {
            "cveId": "CVE-1999-0020",
            "state": "REJECTED",
            "assignerShortName": "mitre",
            "datePublished": "2000-02-04T05:00:00.000Z"
          },
          "containers": {
            "cna": {
              "affected": [
                { "vendor": "OpenSSL", "product": "OpenSSL", "versions": [ { "version": "*", "status": "affected" } ] }
              ],
              "rejectedReasons": [
                { "lang": "en", "value": "DO NOT USE THIS CANDIDATE NUMBER. Duplicate." }
              ]
            }
          }
        }
        """);

        if (includeInvalidFiles)
        {
            File.WriteAllText(Path.Combine(year2025, "CVE-2025-9998.json"), "{ invalid-json ");
            File.WriteAllText(Path.Combine(year2025, "CVE-2025-9999.json"), """
            {
              "dataType": "NOT_A_CVE",
              "cveMetadata": { "cveId": "BAD-ID" }
            }
            """);
        }

        if (includeDuplicateCve)
        {
            var dupDir = Path.Combine(root, "cves", "2025", "dup");
            Directory.CreateDirectory(dupDir);
            File.WriteAllText(Path.Combine(dupDir, "CVE-2025-0002-copy.json"),
                File.ReadAllText(Path.Combine(year2025, "CVE-2025-0002.json")));
        }

        return root;
    }

    [Fact]
    public async Task MitreImport_ShouldStoreObjectsTacticsTechniquesRelationshipsAndRevokedProvenance()
    {
        var dbPath = CreateDbPath();
        var bundlePath = WriteSampleMitreBundle();
        var store = new ThreatIntelSqliteStore(dbPath);
        var sync = new ThreatIntelSyncService(store);

        var report = await sync.SyncMitreAttackAsync(bundlePath);

        Assert.Equal(SyncStatus.Succeeded, report.Status);
        Assert.True(report.IntegrityVerified);
        Assert.Equal("20.1", report.SourceVersion);
        Assert.NotNull(report.SourceDate);
        Assert.Equal(10, report.TotalScanned);
        Assert.Equal(10, report.ImportedCount);
        Assert.Equal(0, report.ErrorCount);

        var status = await store.GetStatusAsync();
        Assert.Equal(7, status.AttackObjectCount);
        Assert.Equal(1, status.AttackTacticCount);
        Assert.Equal(4, status.AttackTechniqueCount);
        Assert.Equal(3, status.AttackRelationshipCount);

        var powershell = await store.GetTechniqueByAttackIdAsync("T1059.001");
        Assert.NotNull(powershell);
        Assert.True(powershell!.IsSubtechnique);
        Assert.Equal("T1059", powershell.ParentAttackId);
        Assert.Equal("attack-pattern--t1059", powershell.ParentStixId);
        Assert.Contains("execution", powershell.Tactics);

        var extRefs = await store.GetExternalReferencesAsync(powershell.StixId);
        Assert.Equal(2, extRefs.Count);

        // Objets révoqués et dépréciés conservés avec provenance sans polluer les recherches actives par défaut
        Assert.Null(await store.GetTechniqueByAttackIdAsync("T1066", includeRevokedOrDeprecated: false));
        var revoked = await store.GetTechniqueByAttackIdAsync("T1066", includeRevokedOrDeprecated: true);
        Assert.NotNull(revoked);
        Assert.True(revoked!.IsRevoked);
        Assert.Equal("attack-pattern--t1059", revoked.RevokedByStixId);

        var deprecated = await store.GetTechniqueByAttackIdAsync("T1153", includeRevokedOrDeprecated: true);
        Assert.NotNull(deprecated);
        Assert.True(deprecated!.IsDeprecated);

        // Relations ATT&CK
        var rels = await store.GetRelationshipsForObjectAsync(powershell.StixId);
        Assert.Contains(rels, r => r.RelationshipType == "subtechnique-of" && r.TargetRef == "attack-pattern--t1059");
        Assert.Contains(rels, r => r.RelationshipType == "mitigates" && r.SourceRef == "course-of-action--m1042");
    }

    [Fact]
    public async Task CveImport_ShouldParseCnaAdpCweReferencesAffectedAndTolerateInvalidFiles()
    {
        var dbPath = CreateDbPath();
        var cveDir = WriteSampleCveDirectory(includeInvalidFiles: true, includeDuplicateCve: true);
        var store = new ThreatIntelSqliteStore(dbPath);
        var sync = new ThreatIntelSyncService(store);

        var report = await sync.SyncCveListV5Async(cveDir);

        Assert.Equal(SyncStatus.Succeeded, report.Status);
        Assert.True(report.IntegrityVerified);
        Assert.Equal(3, report.ImportedCount); // CVE-2025-0001, CVE-2025-0002, CVE-1999-0020
        Assert.Equal(2, report.SkippedCount);  // delta.json + duplicate CVE-2025-0002
        Assert.Equal(2, report.RejectedCount); // malformed JSON + BAD-ID
        Assert.Equal(2, report.ErrorCount);
        Assert.NotNull(report.SourceDate);

        var importErrors = await store.GetImportErrorsAsync(report.SyncId);
        Assert.Equal(2, importErrors.Count);

        var cve1 = await store.GetCveByIdAsync("CVE-2025-0001");
        Assert.NotNull(cve1);
        Assert.Equal("HIGH", cve1!.HighestSeverity); // ADP 8.1 overrides CNA 6.5
        Assert.Equal(8.1, cve1.HighestCvssScore);
        Assert.Contains(cve1.Weaknesses, w => w.CweId == "CWE-36" && w.ContainerSource == "cna");
        Assert.Contains(cve1.Weaknesses, w => w.CweId == "CWE-22" && w.ContainerSource == "adp:CISA-ADP");
        Assert.Contains(cve1.References, r => r.ContainerSource == "cna");
        Assert.Contains(cve1.References, r => r.ContainerSource == "adp:CISA-ADP");

        var rejectedCve = await store.GetCveByIdAsync("CVE-1999-0020");
        Assert.NotNull(rejectedCve);
        Assert.Equal("REJECTED", rejectedCve!.State);
        Assert.Contains("Duplicate", rejectedCve.PrimaryDescription, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task ReimportAndSync_ShouldBeIdempotentWithoutDuplicatesAndPreserveSourceTraceability()
    {
        var dbPath = CreateDbPath();
        var bundlePath = WriteSampleMitreBundle();
        var cveDir = WriteSampleCveDirectory();
        var store = new ThreatIntelSqliteStore(dbPath);
        var sync = new ThreatIntelSyncService(store);

        var firstMitre = await sync.SyncMitreAttackAsync(bundlePath);
        var firstCve = await sync.SyncCveListV5Async(cveDir);
        Assert.Equal(SyncStatus.Succeeded, firstMitre.Status);
        Assert.Equal(SyncStatus.Succeeded, firstCve.Status);

        // Deuxième synchronisation sans modification -> SkippedUnchanged (idempotence)
        var skippedMitre = await sync.SyncMitreAttackAsync(bundlePath, forceReimport: false);
        var skippedCve = await sync.SyncCveListV5Async(cveDir, forceReimport: false);
        Assert.Equal(SyncStatus.SkippedUnchanged, skippedMitre.Status);
        Assert.Equal(SyncStatus.SkippedUnchanged, skippedCve.Status);

        // Réimportation forcée -> aucun doublon
        var reimportMitre = await sync.SyncMitreAttackAsync(bundlePath, forceReimport: true);
        var reimportCve = await sync.SyncCveListV5Async(cveDir, forceReimport: true);
        Assert.Equal(SyncStatus.Succeeded, reimportMitre.Status);
        Assert.Equal(0, reimportMitre.ImportedCount);
        Assert.Equal(10, reimportMitre.UpdatedCount);
        Assert.Equal(SyncStatus.Succeeded, reimportCve.Status);
        Assert.Equal(0, reimportCve.ImportedCount);
        Assert.Equal(3, reimportCve.UpdatedCount);

        var status = await store.GetStatusAsync();
        Assert.Equal(4, status.AttackTechniqueCount);
        Assert.Equal(3, status.CveRecordCount);
        Assert.Equal(2, status.DataSources.Count);
        Assert.All(status.DataSources, ds =>
        {
            Assert.False(string.IsNullOrWhiteSpace(ds.Version));
            Assert.False(string.IsNullOrWhiteSpace(ds.Fingerprint));
            Assert.NotNull(ds.SourceDate);
        });
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task TextSearch_ShouldWorkWithFts5AndLikeFallback(bool enableFts5)
    {
        var dbPath = CreateDbPath($"ti-fts-{enableFts5}.db");
        var bundlePath = WriteSampleMitreBundle();
        var cveDir = WriteSampleCveDirectory();
        var store = new ThreatIntelSqliteStore(new ThreatIntelDatabaseOptions(dbPath, EnableFts5: enableFts5));
        var sync = new ThreatIntelSyncService(store);

        await sync.SyncAllAsync(bundlePath, cveDir);

        var status = await store.GetStatusAsync();
        Assert.Equal(enableFts5, status.Fts5Enabled);

        var mitreMatches = await store.SearchTechniquesAsync("PowerShell", tacticShortName: "execution");
        Assert.Contains(mitreMatches, t => t.AttackId == "T1059.001");

        var cveMatches = await store.SearchCvesAsync("OpenSSL");
        var matched = Assert.Single(cveMatches); // REJECTED CVE excluded by default
        Assert.Equal("CVE-2025-0002", matched.CveId);
    }

    [Fact]
    public async Task InterruptedTransaction_ShouldRollbackAndPreserveLastValidDatabaseAndBackup()
    {
        var dbPath = CreateDbPath();
        var bundlePath = WriteSampleMitreBundle();
        var cveDir = WriteSampleCveDirectory();
        var store = new ThreatIntelSqliteStore(dbPath);
        var sync = new ThreatIntelSyncService(store);

        var initialMitre = await sync.SyncMitreAttackAsync(bundlePath);
        var initialCve = await sync.SyncCveListV5Async(cveDir);
        Assert.Equal(SyncStatus.Succeeded, initialMitre.Status);
        Assert.Equal(SyncStatus.Succeeded, initialCve.Status);

        // Interruption simulée en pleine transaction MITRE
        var failedReport = await sync.SyncMitreAttackInternalAsync(
            bundlePath,
            forceReimport: true,
            beforeCommitHook: (_, _) => throw new InvalidOperationException("Simulated power loss before commit"),
            CancellationToken.None);

        Assert.Equal(SyncStatus.Failed, failedReport.Status);
        Assert.False(string.IsNullOrWhiteSpace(failedReport.BackupPath));
        Assert.True(File.Exists(failedReport.BackupPath));
        Assert.True(failedReport.IntegrityVerified);

        // La dernière base valide doit être intégralement conservée
        var status = await store.GetStatusAsync();
        Assert.Equal(4, status.AttackTechniqueCount);
        Assert.Equal(3, status.CveRecordCount);
        Assert.NotNull(await store.GetTechniqueByAttackIdAsync("T1059.001"));
        Assert.Equal(SyncStatus.Failed, status.RecentSyncs[0].Status);

        // Annulation via CancellationToken sur CVE doit également préserver les données existantes
        using var cts = new CancellationTokenSource();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            sync.SyncCveListV5InternalAsync(
                cveDir,
                forceReimport: true,
                beforeCommitHook: (_, _) =>
                {
                    cts.Cancel();
                    cts.Token.ThrowIfCancellationRequested();
                    return Task.CompletedTask;
                },
                cts.Token));

        var afterCancelStatus = await store.GetStatusAsync();
        Assert.Equal(3, afterCancelStatus.CveRecordCount);
        Assert.Equal(SyncStatus.Failed, afterCancelStatus.RecentSyncs[0].Status);
        Assert.True(await store.VerifyIntegrityAsync());
    }

    [Fact]
    public async Task InvalidSourceValidation_ShouldAbortBeforeModifyingExistingValidDatabase()
    {
        var dbPath = CreateDbPath();
        var bundlePath = WriteSampleMitreBundle();
        var store = new ThreatIntelSqliteStore(dbPath);
        var sync = new ThreatIntelSyncService(store);

        await sync.SyncMitreAttackAsync(bundlePath);

        var badMitrePath = Path.Combine(_tempRoot, "sources", "broken.json");
        File.WriteAllText(badMitrePath, """{ "type": "not-a-bundle" }""");

        var failed = await sync.SyncMitreAttackAsync(badMitrePath);
        Assert.Equal(SyncStatus.Failed, failed.Status);
        Assert.Null(failed.BackupPath);

        var status = await store.GetStatusAsync();
        Assert.Equal(4, status.AttackTechniqueCount);
        Assert.Equal(SyncStatus.Failed, status.RecentSyncs[0].Status);
    }

    [Fact]
    public async Task SqliteCveLookupAndAttackMapper_ShouldEnrichSecurityResearcherAndSystemAudit()
    {
        var dbPath = CreateDbPath();
        var bundlePath = WriteSampleMitreBundle();
        var cveDir = WriteSampleCveDirectory();
        var store = new ThreatIntelSqliteStore(dbPath);
        await new ThreatIntelSyncService(store).SyncAllAsync(bundlePath, cveDir);

        var cveLookup = new SqliteCveLookup(store);
        var attackMapper = new SqliteAttackMapper(store);

        Assert.True(cveLookup.IsConfigured);
        Assert.True(attackMapper.IsConfigured);

        // Version affectée -> trouvée ; version corrigée -> exclue ; REJECTED -> exclue
        var vulnerable = await cveLookup.LookupAsync(new CveLookupQuery("OpenSSL", "3.0.12", "OpenSSL"));
        Assert.True(vulnerable.IsAvailable);
        var match = Assert.Single(vulnerable.Matches);
        Assert.Equal("CVE-2025-0002", match.CveId);
        Assert.Contains("CRITICAL", match.Severity, StringComparison.OrdinalIgnoreCase);

        var patched = await cveLookup.LookupAsync(new CveLookupQuery("Abacus", "2024.210.16036", "Abacus Research AG"));
        Assert.True(patched.IsAvailable);
        Assert.Empty(patched.Matches);

        // Intégration complète dans BasicSecurityResearcher + BasicExplanationEngine
        var t0 = new DateTimeOffset(2026, 6, 1, 10, 0, 0, TimeSpan.Zero);
        var procStart = t0.AddSeconds(-10);
        var ev1 = new SecurityEvent(
            Guid.NewGuid(), t0, "HOST-TI", EventSource.Edr, "ProcessCreate",
            "Suspicious PowerShell execution",
            ProcessId: 4444, ProcessName: "powershell.exe", ProcessStartTime: procStart,
            Properties: new Dictionary<string, string>
            {
                ["CommandLine"] = "powershell.exe -EncodedCommand SQBFAFgA"
            });
        var ev2 = new SecurityEvent(
            Guid.NewGuid(), t0.AddSeconds(5), "HOST-TI", EventSource.SystemAudit, "SoftwareInventory",
            "Detected vulnerable OpenSSL library",
            ProcessId: 4444, ProcessName: "powershell.exe", ProcessStartTime: procStart,
            Properties: new Dictionary<string, string>
            {
                ["SoftwareName"] = "OpenSSL",
                ["SoftwareVersion"] = "3.0.12",
                ["Publisher"] = "OpenSSL"
            });

        var incident = new SecurityIncident(
            Guid.NewGuid(), t0, t0.AddSeconds(10),
            "PowerShell with vulnerable OpenSSL component", "Summary",
            IncidentStatus.Open, AlertSeverity.High, [ev1.EventId, ev2.EventId], []);

        var researcher = new BasicSecurityResearcher(cveLookup: cveLookup, attackMapper: attackMapper);
        var report = await researcher.InvestigateAsync(incident, [ev1, ev2]);

        Assert.Contains(report.AttackMappings, m => m.TechniqueId == "T1059.001" && m.Tactic.Contains("execution"));
        Assert.Contains(report.CveReferences, c => c.CveId == "CVE-2025-0002");
        Assert.Contains(report.ObservedFacts, f => f.Category == "ThreatIntel.MitreAttack");
        Assert.Contains(report.ObservedFacts, f => f.Category == "ThreatIntel.Cve");

        var explanation = new BasicExplanationEngine().ExplainInvestigation(report);
        Assert.Contains(explanation.DeterministicReasoningSteps, s => s.Contains("Threat Intelligence", StringComparison.OrdinalIgnoreCase));

        // Intégration SystemAudit
        var auditAnalyzer = new DeterministicSystemAuditAnalyzer(cveLookup);
        var auditSnapshot = new SystemAuditSnapshot(
            "HOST-TI",
            t0,
            new Dictionary<SystemAuditCategory, AuditCategoryCoverage>
            {
                [SystemAuditCategory.VulnerableSoftware] = new(SystemAuditCategory.VulnerableSoftware, AuditCollectionState.Collected, "Test")
            },
            InstalledSoftware: [new InstalledSoftwareObservation("OpenSSL", "3.0.12", "OpenSSL")]);

        var auditReport = await auditAnalyzer.AnalyzeAsync(auditSnapshot);
        Assert.Contains(auditReport.Findings, f => f.RuleId == "AUDIT-RULE-SW-002" && f.FindingId.Contains("CVE-2025-0002"));
    }

    [Fact]
    public async Task SqliteProviders_WhenDatabaseMissing_ShouldReportUnavailableWithoutFabrication()
    {
        var missingDb = CreateDbPath("missing.db");
        var store = new ThreatIntelSqliteStore(missingDb);
        var cveLookup = new SqliteCveLookup(store);
        var attackMapper = new SqliteAttackMapper(store);

        Assert.False(cveLookup.IsConfigured);
        Assert.False(attackMapper.IsConfigured);

        var cveRes = await cveLookup.LookupAsync(new CveLookupQuery("OpenSSL", "3.0.12"));
        Assert.False(cveRes.IsAvailable);
        Assert.Empty(cveRes.Matches);

        var attRes = await attackMapper.MapAsync([
            new SecurityEvent(Guid.NewGuid(), DateTimeOffset.UtcNow, "HOST-1", EventSource.Edr, "Proc", "ps", ProcessName: "powershell.exe")
        ]);
        Assert.False(attRes.IsAvailable);
        Assert.Empty(attRes.Mappings);
    }
}
