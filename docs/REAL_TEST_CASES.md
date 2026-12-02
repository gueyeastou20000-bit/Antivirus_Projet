# Scénarios de validation temps réel

Ces essais valident la chaîne : inventaire Windows → recherche CVE locale → alerte → affichage WPF. Ils n’utilisent aucun malware réel et ne demandent pas d’exécuter un fichier dangereux.

## Préparation commune

1. Construire l’application avec les dépendances NuGet disponibles.
2. Vérifier que `data/ThreatIntelligence/Database/ThreatIntelligence.db` est présent.
3. Démarrer l’interface WPF et ouvrir **Inventaire & vulnérabilités**.
4. Pour chaque essai, noter l’heure, le résultat affiché et l’événement dans les journaux.

## 1. Logiciel avec correspondance CVE

**Objectif :** vérifier l’inventaire nom/éditeur/version et la corrélation CVE.

- Utiliser un poste de test possédant un logiciel dont le nom et la version sont connus dans la base locale.
- Pour une démonstration reproductible, préparer une observation de test correspondant à `log4j-core 2.14.1` et rechercher `CVE-2021-44228` dans la base ; ne pas installer ni lancer une version vulnérable.
- Cliquer sur **Actualiser l’audit**.

**Résultat attendu :** le logiciel apparaît dans l’inventaire, une ligne CVE est créée avec sa gravité, et le compteur de vulnérabilités augmente. Une correspondance n’est une alerte que lorsque le logiciel réellement installé est identifié par l’inventaire ; la fixture de démonstration sert uniquement à valider la base et l’interface.

## 2. Logiciel sans correspondance CVE

**Objectif :** vérifier l’absence de faux positifs.

- Choisir un composant interne ou un logiciel à jour qui n’a pas de correspondance dans la base.
- Relancer l’audit.

**Résultat attendu :** le logiciel peut être listé dans l’inventaire, mais aucune ligne CVE n’est créée pour lui. Le statut de la base reste **Disponible** et l’application continue même si certains éditeurs ou versions sont inconnus.

## 3. Fichier EICAR bloqué avant exécution

**Objectif :** valider la détection NGAV avec un fichier de test standard, inoffensif et non exécutable comme malware.

- Créer le fichier de test EICAR uniquement à partir de la chaîne officielle dans `demo/KeySecurity.Sandbox.Demo` ou utiliser le fichier déjà généré par la démonstration.
- Le copier vers un dossier surveillé, sans le lancer.

**Résultat attendu :** l’agent signale `Malicious`, l’indicateur `eicar_test_file`, une gravité **Critical** et un score de risque de `1.00`, puis bloque ou met en quarantaine le fichier selon la politique active. Ne jamais télécharger un malware réel et ne jamais exécuter EICAR.

## 4. Indicateurs de fichier suspects mais inoffensifs

**Objectif :** vérifier que les indicateurs sont signalés sans fabriquer une menace réelle.

- Créer `facture.pdf.exe.txt` contenant du texte banal.
- Créer une archive ZIP contenant uniquement ce fichier texte et, séparément, un faux nom `update.exe` contenant du texte ; ne pas rendre le fichier exécutable et ne pas le lancer.
- Déposer les fichiers dans le dossier de test surveillé.

**Résultat attendu :** l’application peut signaler les indicateurs de double extension, d’archive ou de nom trompeur comme événements à faible ou moyen risque selon la politique. Elle ne doit pas déclarer automatiquement ces fichiers comme malware confirmé ni les exécuter. Une alerte claire doit distinguer **indicateur suspect** de **détection malveillante**.

## Limites et critères d’acceptation

- La recherche CVE dépend de la qualité du nom, de l’éditeur et de la version publiés par Windows ; les logiciels portables ou les versions non standard peuvent ne pas être corrélés.
- La base locale doit être présente et lisible. Sinon, la vue affiche **Indisponible** et n’invente pas de vulnérabilités.
- La détection EICAR valide le pipeline NGAV, mais ne prouve pas la détection de toutes les familles de ransomware ou de toutes les techniques de chiffrement.
- Aucun téléchargement, lancement ou manipulation de malware réel n’est requis ni recommandé pour cette validation.
