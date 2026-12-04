# NGAV — périmètre du membre 2

Ce module analyse les contenus sans les exécuter. Les scores sont des signaux pour les autres modules ; ils ne déclenchent pas seuls de suppression ou de quarantaine.

## Analyse de fichiers

`FileScanner` regroupe les signatures SHA-256/EICAR, les empreintes floues SimHash, YARA, les heuristiques PE/ELF, les scripts, les projets VBA OOXML/OLE et les verdicts de sandbox indexés par SHA-256. Les fichiers de plus de 50 MiB sont ignorés par le chemin fichier.

```csharp
using var yara = new YaraRuleScanner([@"C:\KeySecurity\rules\local.yar"]);
using var scanner = new FileScanner(
    signatureScanner: new SignatureScanner(knownBadSha256: knownHashes),
    yaraRuleScanner: yara,
    sandboxVerdictCache: verdictCache);

var result = scanner.ScanFile(path);
```

Les règles `.yar` et `.yara` sont compilées par `Microsoft.O365.Security.Native.libyara.NET.Core`. Le projet est configuré pour le runtime Windows x64. Les signatures fuzzy sont des empreintes SimHash NGAV de 64 bits et ne sont pas interchangeables avec ssdeep ; leur seuil de similarité est réglable dans `FuzzySignature`.

## Phishing

`PhishingAnalyzer` vérifie localement les formes d'URL à risque, compare les domaines avec une liste locale et inspecte les pièces jointes via `FileScanner`. Il ne visite aucune URL. Un fournisseur de réputation peut être branché avec `IUrlReputationProvider` ; cette interface peut appeler un service de l'équipe ou un cache sans imposer de fournisseur externe au module.

## Événements M1, signaux M4 et verdicts M3

M1 reste responsable de la collecte système et du bus. Son `SecurityEvent` se mappe avec `NgavM1EventMapper`, et `EventBusNgavSource<TEvent>` transforme son abonnement callback en source asynchrone bornée. Les catégories Process/File/Download et types Created/Modified/Deleted/Executed sont compris. Le mapping utilise l'acteur (PID/nom), le chemin cible, l'identifiant d'événement et les métadonnées `commandLine` et `previousPath`.

Après fusion avec les contrats M1, l'abonnement se branche ainsi (l'objet `bus` est l'`IEventBus` de M1) :

```csharp
var source = new EventBusNgavSource<SecurityEvent>(
    (handler, ct) => bus.SubscribeAsync(
        new EventFilter(Categories: new HashSet<EventCategory>
        {
            EventCategory.Process, EventCategory.File, EventCategory.Download
        }), handler, ct),
    evt => NgavM1EventMapper.Map(
        evt.Id, evt.Category.ToString(), evt.Type.ToString(), evt.Timestamp,
        evt.Actor.Pid, evt.Actor.ProcessName,
        targetPath: evt.Target.Path, sha256: evt.Target.Hash, metadata: evt.Metadata));
```

`NgavEventMonitor` émet les signaux bruts par `INgavSignalSink` (à mapper vers l'entrée M4) et les alertes par `INgavAlertSink` (à publier sur le bus M1 et l'historique M5). M3 transmet son verdict `NgavSandboxVerdict` avec le SHA-256, la classe et la confiance ; le cache réinjecte le résultat dans le scan suivant du même fichier.

## Comportement et ransomware

`ProcessBehaviorAnalyzer` examine les commandes de processus fournies par M1. `RansomwareBehaviorDetector` compte les événements d'écriture/création/renommage/suppression sur une fenêtre glissante et signale les chemins canaris configurés. Un canari touché produit une proposition supervisée `SuspendProcess` ; une rafale d'écriture produit une proposition `RestoreFromBackup` pour le fichier concerné. M2 n'exécute pas ces actions : M1 possède l'autorisation, l'exécution et l'accès aux sauvegardes.

Les seuils comportementaux et les heuristiques URL sont des indicateurs démonstratifs à calibrer avec des événements représentatifs avant un déploiement. La réputation distante et le flux OS de collecte restent des adaptateurs fournis par les modules propriétaires de ces responsabilités.
