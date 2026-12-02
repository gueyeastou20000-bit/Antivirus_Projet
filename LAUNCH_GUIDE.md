# GUIDE DE LANCEMENT - KEYSECURITY AI
## Branch: `integration/keysecurity-complete`

---

## 🚀 Démarrage Rapide

Après clonage de la branche `integration/keysecurity-complete`:

### 1. Restaurer les dépendances NuGet
```bash
cd C:\Users\GOLD COMPUTERS\Documents\GitHub\DEVOIR_C#\Antivirus_Projet
dotnet restore
```

### 2. Builder la solution complète
```bash
dotnet build KeySecurityAI.slnx -c Debug
```

### 3. Lancer uniquement l'interface UI (M5)
```bash
dotnet run --project ui/KeySecurityAI/KeySecurityAI.csproj --no-build
```

### 4. Lancer le service Agent (M1 - Core)
```bash
dotnet run --project src/KeySecurity.Agent/KeySecurity.Agent.csproj --no-build
```

### 5. Exécuter les tests
```bash
# Tous les tests
dotnet test KeySecurityAI.slnx

# Tests spécifiques
dotnet test tests/KeySecurity.Sandbox.Tests/KeySecurity.Sandbox.Tests.csproj
dotnet test tests/KeySecurity.Ngav.Tests/KeySecurity.Ngav.Tests.csproj
dotnet test tests/KeySecurity.Intelligence.Tests/KeySecurity.Intelligence.Tests.csproj
dotnet test tests/KeySecurity.EDR.Tests/KeySecurity.EDR.Tests.csproj
dotnet test tests/KeySecurity.XDR.Tests/KeySecurity.XDR.Tests.csproj
```

---

## 📋 Architecture des Modules

### M1 - Core & Orchestration
**Projet**: `src/KeySecurity.Agent/`
**Rôle**: Service Worker principal, Bus d'événements, Moteur de politique
**Lancer**: `dotnet run --project src/KeySecurity.Agent/KeySecurity.Agent.csproj`

### M2 - NGAV (Détection)
**Projet**: `src/KeySecurity.Ngav/`
**Rôle**: Moteur de détection par signatures, analyse statique
**Tests**: `tests/KeySecurity.Ngav.Tests/`

### M3 - Sandbox (Isolation)
**Projet**: `src/KeySecurity.Sandbox/`
**Rôle**: Analyseur sandboxé, support VMware/Windows Sandbox, KDI
**Tests**: `tests/KeySecurity.Sandbox.Tests/` (342 tests avancés)
**Demo**: `demo/KeySecurity.Sandbox.Demo/`

### M4 - Intelligence (Research & Response)
**Projets**: 
- `assistant/KeySecurity.Intelligence/` - Research, Remediator
- `assistant/KeySecurity.EDR/` - Endpoint Detection
- `assistant/KeySecurity.XDR/` - Cross-Domain Response
**Tests**: 
- `tests/KeySecurity.Intelligence.Tests/`
- `tests/KeySecurity.EDR.Tests/`
- `tests/KeySecurity.XDR.Tests/`

### M5 - Interface Utilisateur
**Projet**: `ui/KeySecurityAI/`
**Rôle**: Interface WPF, Tableaux de bord, Observabilité
**Lancer**: `dotnet run --project ui/KeySecurityAI/KeySecurityAI.csproj`

---

## 🔧 Configurations Recommandées

### Pour le Développement
```bash
# Debug avec tous les logs
dotnet run --project src/KeySecurity.Agent/KeySecurity.Agent.csproj --configuration Debug
```

### Pour les Tests
```bash
# Tous les tests en mode verbose
dotnet test KeySecurityAI.slnx --verbosity detailed
```

### Pour la Démonstration Sandbox
```bash
dotnet run --project demo/KeySecurity.Sandbox.Demo/KeySecurity.Sandbox.Demo.csproj
```

---

## 🗂️ Données Threat Intelligence

**Localisation**: `data/ThreatIntelligence/`

Les bases de données SQLite se trouvent:
- `data/ThreatIntelligence/Database/` (CVE, MITRE ATT&CK)
- `data/ThreatIntelligence/Sources/` (fichiers source, importeurs)

**Initialisaton** (première exécution):
```bash
# Les importeurs vont auto-détecter les bases locales:
# - CveListV5Importer pour les CVE
# - MitreAttackStixImporter pour MITRE ATT&CK
```

---

## 🧪 Workflow de Développement

### 1. Modifier du code
```bash
# Éditer les fichiers .cs
```

### 2. Builder rapidement (un projet)
```bash
dotnet build src/KeySecurity.Sandbox/KeySecurity.Sandbox.csproj
```

### 3. Lancer les tests locaux
```bash
dotnet test tests/KeySecurity.Sandbox.Tests/ --no-build
```

### 4. Lancer l'appli
```bash
dotnet run --project ui/KeySecurityAI/KeySecurityAI.csproj
```

---

## ⚠️ Dépannage Courant

### NuGet Timeout
**Problème**: Les packages gRPC ne téléchargent pas
**Solution**:
```bash
# Augmenter le timeout
set DOTNET_HTTP_CLIENT_TIMEOUT_SECONDS=300
dotnet restore
```

### Application ne lance pas
**Problème**: "File not found" après `--no-build`
**Solution**: Faire un build d'abord
```bash
dotnet build ui/KeySecurityAI/KeySecurityAI.csproj
dotnet run --project ui/KeySecurityAI/KeySecurityAI.csproj --no-build
```

### Tests ne compilent pas
**Problème**: Références de projet cassées
**Solution**:
```bash
dotnet clean
dotnet restore
dotnet build KeySecurityAI.slnx
```

---

## 📊 Vérifications d'Intégration

### Vérifier que tous les modules sont présents
```bash
dotnet sln KeySecurityAI.slnx list
```

### Vérifier les références de projet
```bash
# Chaque projet doit référencer ses dépendances
Get-ChildItem -Recurse -Filter "*.csproj" | ForEach-Object {
	Write-Host $_.FullName
	[xml]$xml = Get-Content $_.FullName
	$xml.Project.ItemGroup.ProjectReference | ForEach-Object { Write-Host "  -> " $_.Include }
}
```

### Exécuter l'analyseur de solution
```bash
dotnet build KeySecurityAI.slnx --no-restore -verbosity:diagnostic
```

---

## 🎯 Workflow Recommandé pour Validation Complète

1. **Restaurer NuGet** (attendre connectivité)
   ```bash
   dotnet restore
   ```

2. **Builder la solution**
   ```bash
   dotnet build KeySecurityAI.slnx -c Debug
   ```

3. **Lancer les tests**
   ```bash
   dotnet test KeySecurityAI.slnx --no-build
   ```

4. **Lancer le service Core** (dans un terminal)
   ```bash
   dotnet run --project src/KeySecurity.Agent/KeySecurity.Agent.csproj --no-build
   ```

5. **Lancer l'interface UI** (dans un autre terminal)
   ```bash
   dotnet run --project ui/KeySecurityAI/KeySecurityAI.csproj --no-build
   ```

6. **Vérifier la communication**
   - L'interface devrait se connecter au Core via gRPC
   - Les événements doivent circuler
   - L'interface doit afficher le statut du système

---

## 📌 Notes Importantes

- **Ne pas fusionner dans main** avant validation complète
- **Branche d'intégration**: `integration/keysecurity-complete`
- **Documents de référence**: 
  - `INTEGRATION_REPORT.md` - Rapport complet
  - `STATUS_FINAL.md` - Statut et prochaines étapes

---

**Généré par**: Copilot
**Date**: 2 décembre 2026
