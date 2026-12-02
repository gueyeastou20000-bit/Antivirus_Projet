# Threat Intelligence M4 — Architecture SQLite et Synchronisation

Ce module implémente le moteur de Threat Intelligence local du membre 4 (M4) à partir de deux sources locales validées :
1. **MITRE ATT&CK Enterprise 20.1** (`data/ThreatIntelligence/Sources/MITRE/Enterprise/Current/enterprise-attack-20.1.json`)
2. **CVE List V5 — baseline extraite** (`data/ThreatIntelligence/Sources/CVE/Extracted/`)

> **Périmètre strict :** NVD, CPE, CPE Match, CISA KEV et FIRST EPSS ne sont pas intégrés dans cette version.
> M4 reste strictement en lecture/analyse : aucune action système n'est exécutée.

---

## 1. Architecture SQLite (`data/ThreatIntelligence/Database/ThreatIntelligence.db`)

Gérée par `ThreatIntelSqliteStore` (`WAL`, clés étrangères activées, `PRAGMA integrity_check`).

### Tables principales
- **Traçabilité & synchronisation** :
  - `schema_metadata` : version du schéma et disponibilité FTS5 (`fts5_enabled`).
  - `data_sources` : source, chemin, version, date source (`modified` / `fetchTime`), empreinte SHA-256, nombre d'enregistrements, horodatage et `last_sync_id`.
  - `sync_history` : historique complet des synchronisations (`Running`, `Succeeded`, `Failed`, `SkippedUnchanged`), compteurs et chemin de sauvegarde.
  - `import_errors` : erreurs par élément ou fichier lors de l'importation sans bloquer l'ensemble du lot.
- **MITRE ATT&CK Enterprise** :
  - `attack_objects` : tous les objets STIX 2.1 (techniques, tactiques, mitigations, groupes, malwares, outils, campagnes, stratégies de détection, analytiques, sources/composants de données), avec flags `is_revoked`, `is_deprecated`, `revoked_by_stix_id` et `raw_json`.
  - `attack_tactics` : tactiques (`TAxxxx`, `shortname`).
  - `attack_techniques` & `attack_technique_tactics` : techniques et sous-techniques (`Txxxx`, `Txxxx.xxx`), parenté (`parent_attack_id`, `parent_stix_id`), plateformes, sources de données et détection.
  - `attack_relationships` : relations STIX (`uses`, `mitigates`, `subtechnique-of`, `detects`, `revoked-by`, `attributed-to`).
  - `attack_external_references` : références externes et URL officielles.
  - `attack_techniques_fts` *(FTS5 si supporté)* : index plein texte sur `attack_id`, `name`, `description`, `tactics`, `platforms`, `detection_text`.
- **CVE List V5** :
  - `cve_records` : métadonnées (`cve_id`, `state`, `assigner_short_name`, dates, titre, description principale, score CVSS maximal et sévérité).
  - `cve_descriptions` : descriptions et motifs de rejet (`CNA` et `ADP`).
  - `cve_affected_products` : vendeur, produit, package, noms normalisés indexés, `defaultStatus`, `versions_json`, `platforms_json`, `cpes_json` (`CNA` et `ADP`).
  - `cve_references` : URL, noms et tags (`CNA` et `ADP`).
  - `cve_weaknesses` : identifiants CWE et descriptions (`CNA` et `ADP`).
  - `cve_records_fts` *(FTS5 si supporté)* : index plein texte sur `title`, `primary_description`, `affected_summary`, `cwe_summary`.

---

## 2. Importation et synchronisation idempotente

- `MitreAttackStixImporter` :
  - Valide la structure `bundle` STIX et extrait version + date depuis `x-mitre-collection`.
  - Préserve les identifiants STIX, relations `revoked-by` / `subtechnique-of`, objets révoqués/dépréciés et références externes.
- `CveListV5Importer` :
  - Parcourt récursivement les fichiers `.json` extraits en flux parallèle (`Channel<T>`) avec écriture transactionnelle préparée.
  - Ignore proprement les métadonnées non-CVE (`delta.json`, `deltaLog.json`) tout en récupérant `fetchTime` pour la traçabilité.
  - Extrait les conteneurs `cna` et `adp`, rejette les fichiers invalides dans `import_errors` sans interrompre le lot, et déduplique par `cveId`.
- `ThreatIntelSyncService` :
  - Valide les sources **avant** toute modification destructive.
  - Crée une sauvegarde SQLite (`CreateBackupAsync`) avant remplacement d'une base existante.
  - Exécute chaque import dans une **transaction SQLite unique** : en cas d'annulation ou d'erreur, effectue un rollback complet, conserve la dernière base valide et enregistre un statut `Failed` (jamais `Succeeded` pour un état incomplet).
  - Ignore de manière idempotente les ré-exécutions lorsque l'empreinte de source est inchangée (`SkippedUnchanged`), ou met à jour sans doublon si `forceReimport: true`.

---

## 3. Services de recherche et utilisation

- `SqliteAttackMapper` (`IAttackMapper`) : associe des événements observables (processus, lignes de commande, règles d'audit, ports, indicateurs M2/M3) aux techniques ATT&CK vérifiées dans SQLite. Retourne `IsAvailable = false` si la base est absente ou vide.
- `SqliteCveLookup` (`ICveLookup`) : recherche des CVE par identifiant exact (`CVE-YYYY-NNNN`) ou par produit/éditeur/version (`CveLookupQuery`), en excluant les fiches `REJECTED` et en évaluant les plages de versions (`lessThan`, `lessThanOrEqual`, `unaffected`).

### Exemple d'utilisation

```csharp
var dbPath = ThreatIntelProviderFactory.DefaultRelativeDatabasePath;
var sync = ThreatIntelProviderFactory.CreateSyncService(dbPath);

await sync.SyncAllAsync(
    ThreatIntelProviderFactory.DefaultRelativeMitreBundlePath,
    ThreatIntelProviderFactory.DefaultRelativeCveExtractedPath);

var researcher = ThreatIntelProviderFactory.CreateResearcher(dbPath);
var auditAnalyzer = ThreatIntelProviderFactory.CreateSystemAuditAnalyzer(dbPath);
```
