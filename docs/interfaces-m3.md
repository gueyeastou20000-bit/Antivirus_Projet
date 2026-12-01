## M3 — Sandbox & KDI (section à coller dans INTERFACES.md)

**Propriétaire :** M3. **Projets :** `KeySecurity.Sandbox`, contrats dans `KeySecurity.Contracts/Sandbox`.

### Ce que M3 expose
| Contrat | Consommateurs | Rôle |
|---|---|---|
| `ISandboxAnalyzer.AnalyzeAsync(SandboxRequest)` → `SandboxReport` | M2, M4 | Analyse d'un fichier (hash, format, entropie, indicateurs, verdict) |
| `IDownloadAnalyzer.ScoreAsync(SandboxRequest)` → `KdiScore` | M2, M4 | Score de confiance [0,1] d'un téléchargement |
| `SandboxVerdictKind` : `Unknown`, `Benign`, `Suspicious`, `Malicious` | M2 (`SandboxVerdictCache`) | `Unknown` = analyse incomplète, jamais une preuve d'innocuité |

### Ce que M3 consomme
- Bus M1 : `Category=Download`, `Type=Created`, `Target.Path` = fichier à analyser. `Metadata["source_url"]` optionnel.

### Ce que M3 publie sur le bus
`Category=Download`, `Type=Detected`, `SourceModule="sandbox"`, `Target.Path`, `Target.Hash` (SHA-256 minuscules), `CorrelationId` repris de la demande.

Sévérité : Malicious → Critical ; Suspicious → High si risque ≥ 0,7, sinon Medium ; Unknown → Low ; Benign → Info.

Clés `Metadata` : `verdict`, `confidence`, `risk_score`, `mode`, `format`, `entropy`, `indicators` (noms séparés par des virgules), `summary`.

### Règles
- M3 ne supprime, ne met en quarantaine et ne modifie rien : il émet un verdict, M4 propose, M1 décide.
- Mode `StaticOnly` : jamais `Malicious` sans observation du comportement, sauf fichier de test EICAR.
- Noms d'indicateurs en snake_case, stables : `double_extension`, `extension_mismatch`, `pe_rwx_section`, `pe_packer_section`, `pe_high_entropy_section`, `pe_entrypoint_outside_section`, `pe_no_imports`, `pe_malformed`, `archive_path_traversal`, `archive_contains_executable`, `archive_double_extension`, `archive_bomb_suspected`, `archive_corrupt`, `high_entropy`, `eicar_test_file`.

### KDI progressif (analyse pendant le téléchargement)
- `ProgressiveDownloadAnalyzer.WatchAsync(SandboxRequest)` suit un fichier en cours d'écriture et produit des `DownloadProgress` : `InProgress`, `EarlyWarning`, `Completed`, `Abandoned`.
- Pendant le téléchargement, seul le début du fichier (1 Mo) est inspecté : en-tête PE (sections de packer, RWX), noms d'entrées ZIP lus dans les en-têtes locaux, nom du fichier (double extension), signature EICAR.
- Le fichier est considéré terminé quand sa taille est stable depuis 3 s et qu'il n'est plus ouvert en écriture. Les noms temporaires des navigateurs (`.crdownload`, `.part`, `.download`, `.opdownload`, `.tmp`) ne sont jamais traités comme terminés : le suivi passe au nom final au renommage.
- Avec `SandboxBusSubscriber(bus, analyzer, new ProgressiveDownloadAnalyzer(analyzer))`, chaque événement `Download/Created` est suivi en arrière-plan (8 suivis simultanés au maximum) et M3 publie :
  - **`phase=early_warning`** : `verdict=Suspicious`, `Target.Hash` absent (le fichier n'est pas terminé), `bytes_seen`, `indicators`. À ne pas mettre en cache par SHA-256.
  - **`phase=final`** : mêmes clés que ci-dessus, plus `kdi_trust` (0 à 1), `kdi_reasons` et `bytes_seen`. Contient le SHA-256 dans `Target.Hash`.
  - **`phase=abandoned`** : `verdict=Unknown`, `reason` (`timeout` ou `file_removed`).
- Source du téléchargement : `Metadata["source_url"]` de l'événement `Download/Created` (optionnel).

### Mode isolé (Windows Sandbox)
- `IsolatedSandboxAnalyzer` fait d'abord l'analyse statique. Seuls les fichiers `Suspicious` exécutables (PE hors `.dll`, scripts) sont lancés dans un environnement isolé (30 s d'observation par défaut).
- Le verdict peut alors être `Malicious` avec `Mode=Isolated`. Si l'isolation échoue, le rapport statique est rendu avec l'indicateur `isolation_unavailable`.
- Une seule exécution isolée à la fois (Windows Sandbox n'autorise qu'une instance) : compter 1 à 2 minutes par fichier. Les appelants (M2, M4) ne doivent pas bloquer dessus.
- Indicateurs de comportement : `ransomware_like_activity`, `canary_files_modified`, `persistence_run_key`, `persistence_scheduled_task`, `persistence_startup_folder`, `suspicious_child_process`, `network_attempt`, `dropped_executable`, `mass_file_creation`, `isolation_unavailable`.
- Prérequis : Windows 10/11 Pro, Entreprise ou Éducation, avec la fonctionnalité « Bac à sable Windows » activée.

### Branchement côté Agent (M1)
```csharp
builder.Services.AddSingleton<StaticSandboxAnalyzer>();
builder.Services.AddSingleton<ISandboxAnalyzer>(sp =>
{
    ISandboxAnalyzer analyzer = sp.GetRequiredService<StaticSandboxAnalyzer>();
    if (WindowsSandboxBackend.IsAvailable)
        analyzer = new IsolatedSandboxAnalyzer(analyzer, new WindowsSandboxBackend());
    return new CachingSandboxAnalyzer(analyzer);
});
builder.Services.AddSingleton<IDownloadAnalyzer, KdiAnalyzer>();
builder.Services.AddSingleton(sp => new SandboxBusSubscriber(
    sp.GetRequiredService<IEventBus>(),
    sp.GetRequiredService<ISandboxAnalyzer>(),
    new ProgressiveDownloadAnalyzer(sp.GetRequiredService<ISandboxAnalyzer>())));
// au démarrage : await app.Services.GetRequiredService<SandboxBusSubscriber>().StartAsync();
```
`CachingSandboxAnalyzer` met les rapports en cache (1 h, 1000 entrées par défaut), fusionne les demandes identiques simultanées
et limite les analyses parallèles (2 par défaut). Un fichier modifié ou encore en cours d'écriture est ré-analysé.
