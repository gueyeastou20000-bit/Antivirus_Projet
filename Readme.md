# KEYSECURITY AI

**Agent intelligent de cybersécurité pour Windows**

> Détecter. Analyser. Comprendre. Protéger.

## 1. Présentation du projet

KEYSECURITY AI est un projet de logiciel de cybersécurité destiné aux ordinateurs Windows. Son ambition est de dépasser le fonctionnement d'un antivirus traditionnel en proposant un agent de sécurité intelligent capable de surveiller le système, d'identifier les menaces, d'analyser les comportements suspects, d'expliquer les risques et de proposer des mesures de protection.

Le projet associe plusieurs approches de cybersécurité : NGAV (Next-Generation Antivirus), EDR (Endpoint Detection and Response), analyse des téléchargements, sandbox et agents intelligents.

KEYSECURITY AI repose sur un principe d'autonomie supervisée : l'agent peut effectuer certaines opérations de protection selon des règles prédéfinies, tandis que les décisions sensibles restent sous le contrôle de l'utilisateur.

## 2. Objectifs

- Détecter les fichiers malveillants et les comportements suspects.
- Analyser les fichiers avant leur exécution.
- Surveiller les activités importantes du système.
- Identifier les configurations dangereuses et les vulnérabilités.
- Analyser les téléchargements provenant de différentes sources.
- Détecter les périphériques USB potentiellement dangereux.
- Fournir des explications compréhensibles sur les alertes.
- Proposer des actions correctives contrôlées.
- Réduire les faux positifs et les interventions inutiles.

## 3. Architecture fonctionnelle

Le projet est organisé en plusieurs modules indépendants.

### NGAV — Moteur antivirus nouvelle génération

Responsable de l'inspection et de la détection des menaces.

Fonctionnalités envisagées :
- Analyse de fichiers et calcul d'empreintes.
- Détection par signatures et règles YARA.
- Analyse statique des exécutables.
- Analyse heuristique et comportementale.
- Détection de comportements associés aux ransomwares.
- Mise en quarantaine des fichiers suspects.
- Analyse des supports USB.

### EDR — Surveillance et réponse sur le système

Responsable de la collecte des événements et de la surveillance du poste Windows.

Fonctionnalités envisagées :
- Surveillance des processus.
- Collecte d'événements système.
- Suivi des activités de fichiers et des connexions réseau.
- Détection des comportements inhabituels.
- Reconstitution de chronologies d'incidents.
- Transmission des événements aux autres modules.

### AI Agents — Intelligence et prise de décision

Ce module doit accueillir deux agents complémentaires.

**Security Researcher**
- Étudie les alertes.
- Analyse les événements et les preuves disponibles.
- Recherche le contexte d'une menace.
- Produit une explication et une évaluation du risque.

**Security Remediator**
- Prépare des plans de correction.
- Propose des mesures de remédiation.
- Exécute uniquement les actions autorisées.
- Vérifie les résultats des interventions.

Un moteur de politiques contrôle les autorisations. Les agents IA ne peuvent pas s'accorder eux-mêmes des privilèges.

### Network / XDR / KDI

Ce module regroupe les fonctionnalités liées à l'environnement réseau et à l'analyse des téléchargements.

**KDI — KEYSECURITY Download Intelligence**
- Analyse des fichiers téléchargés.
- Vérification des empreintes et signatures numériques.
- Inspection des fichiers et archives.
- Transmission des résultats au moteur NGAV.
- Identification des téléchargements suspects.

**Audit système**
- Inspection des ports ouverts.
- Vérification des services exposés.
- Identification de configurations risquées.
- Recommandations de sécurisation.

L'évolution vers une architecture XDR est envisagée, mais elle ne constitue pas une priorité du premier prototype.

### Sandbox

Environnement d'analyse contrôlé destiné à étudier les fichiers suspects et leurs comportements.

Pistes de développement :
- Analyse statique préalable.
- Exécution isolée lorsque l'environnement le permet.
- Observation des comportements.
- Production d'un rapport d'analyse.
- Transmission du verdict au moteur de décision.

Une véritable isolation doit être mise en place avant toute exécution de fichiers potentiellement malveillants.

### Détection USB intelligente

Fonctionnalité destinée à identifier les périphériques USB et à analyser les risques associés.

Pistes de développement :
- Détection des branchements et débranchements.
- Identification des caractéristiques du périphérique.
- Inspection des fichiers présents sur les supports.
- Détection de configurations USB inhabituelles.
- Gestion des autorisations et des restrictions.

## 4. Autonomie et contrôle utilisateur

KEYSECURITY AI adopte un modèle d'agent autonome supervisé.

Trois catégories d'actions sont envisagées :

1. **Actions automatiques :** opérations limitées et préautorisées, par exemple une mise en quarantaine réversible.
2. **Actions soumises à validation :** suppression définitive, modification de paramètres système ou intervention importante.
3. **Actions interdites :** opérations présentant un risque excessif ou dépassant les autorisations définies.

Chaque décision doit être justifiée et enregistrée.

Le fonctionnement général suit le cycle :

**Observer → Analyser → Évaluer → Décider → Autoriser → Agir → Vérifier**

Lorsque les informations sont insuffisantes, l'agent doit pouvoir s'abstenir.

## 5. Technologies

### Technologies validées

| Élément | Technologie |
|---|---|
| Plateforme cible | Windows |
| Langage de l'application principale | C# |
| Framework graphique | WPF |
| Interface | XAML |
| Environnement | .NET |

### Technologies à étudier

Les technologies destinées aux différents modules ne sont pas encore définitivement choisies.

Rust, C++, Python et d'autres solutions pourront être évalués selon les besoins techniques, les performances, la sécurité et les possibilités d'intégration.

### Communication intermodules

Les modules devront communiquer à travers des contrats d'interface communs.

Les solutions envisagées comprennent :
- Named Pipes.
- gRPC.
- JSON Schema.
- Protocol Buffers.

Le choix définitif sera effectué après étude des besoins.

## 6. Organisation du dépôt

```text
keysecurity-ai/
│
├── contracts/        # Contrats et formats d'échange
│
├── ui/               # Application graphique WPF
│   └── KeySecurityAI/
│
├── docs/             # Documentation du projet
│
├── agent-edr/        # Surveillance et événements système
│
├── ngav/             # Moteur antivirus et détection
│
├── ai-agents/        # Recherche et remédiation intelligentes
│
├── network-xdr-kdi/  # Réseau, audit et analyse des téléchargements
│
├── tests/            # Tests des différents modules
│   ├── agent-edr/
│   ├── ngav/
│   ├── ai-agents/
│   └── network-xdr-kdi/
│
└── README.md
```

Cette structure est évolutive. Les modules peuvent être développés indépendamment, tout en respectant les contrats communs.

## 7. Organisation de l'équipe

L'équipe est composée de cinq membres.

| Rôle | Dossier principal | Responsabilités |
|---|---|---|
| R1 — Architecture et coordination | contracts/, ui/, docs/ | Architecture, contrats, interface et intégration |
| R2 — Ingénierie système | agent-edr/ | Collecte des événements et surveillance Windows |
| R3 — Détection et antivirus | ngav/ | Analyse des fichiers, détection et sandbox |
| R4 — Intelligence artificielle | ai-agents/ | Agents intelligents, politiques et remédiation |
| R5 — Réseau et téléchargements | network-xdr-kdi/ | Audit système, KDI et fonctionnalités réseau |

Les responsabilités pourront évoluer selon les compétences, les contraintes et les priorités du projet.

## 8. Périmètre du premier prototype

Le premier prototype est volontairement réduit afin de produire une application fonctionnelle dans un délai court.

Les priorités sont :

- Une interface graphique WPF opérationnelle.
- Un moteur d'analyse de fichiers.
- Une classification des résultats.
- Une analyse des téléchargements.
- Une première version expérimentale de la sandbox.
- Un système de résultats, d'alertes et d'historique.
- Une première gestion de la quarantaine.

Les fonctionnalités EDR avancées, XDR, anti-phishing avancé, protection USB complète et remédiation autonome approfondie sont des évolutions ultérieures.

Le prototype devra privilégier des fonctionnalités réellement démontrables plutôt qu'une accumulation de modules incomplets.

## 9. Sécurité et principes de développement

- Ne jamais exécuter un fichier suspect directement sur la machine principale pour une démonstration.
- Ne pas confondre un score de confiance avec une autorisation d'action.
- Journaliser les décisions et les interventions.
- Privilégier les actions réversibles.
- Prévoir un comportement prudent en cas d'incertitude.
- Ne pas stocker de secrets ou d'échantillons malveillants dans le dépôt.
- Vérifier les sources des fichiers utilisés pour les tests.
- Protéger les données et respecter la vie privée des utilisateurs.

## 10. Vision à long terme

KEYSECURITY AI ambitionne de devenir un agent de cybersécurité capable de comprendre l'état de sécurité d'un ordinateur, de détecter les menaces, d'expliquer les risques et d'accompagner l'utilisateur dans leur résolution.

L'objectif n'est pas simplement de détecter les menaces, mais de construire un système qui sait analyser, raisonner, agir sous contrôle et vérifier ses propres interventions.

---

**KEYSECURITY AI — Un agent intelligent au service de la sécurité informatique.**