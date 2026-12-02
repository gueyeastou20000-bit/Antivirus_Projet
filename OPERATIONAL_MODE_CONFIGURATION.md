# CONFIGURATION DE MODE OPÉRATIONNEL
## Passage de Démonstration à Opérationnel Réel

---

## 🎯 Pour passer en mode RÉEL

Dans votre code de démarrage (`Program.cs` de KeySecurity.Agent):

### **Avant (Mode Démonstration):**
```csharp
// Exécuteur de démonstration - retourne juste les décisions
var actionExecutor = new ActionExecutor(policyEngine, policyService);

// Collecteur de démonstration - pas de collecte réelle
var telemetryCollector = new UnavailableEndpointTelemetryCollector();
```

### **Après (Mode Réel):**
```csharp
// ✅ Exécuteur RÉEL - exécute les actions sur le système
var actionExecutor = ActionExecutorFactory.CreateActionExecutor(
	engine: policyEngine,
	policyService: policyService,
	mode: ActionExecutorFactory.OperationalMode.Real);  // ✅ RÉEL

// ✅ Collecteur RÉEL - collecte depuis Windows ETW
var telemetryCollector = TelemetryCollectorFactory.CreateCollector(
	hostId: Environment.MachineName,
	mode: TelemetryCollectorFactory.CollectorMode.WindowsETW);  // ✅ ETW RÉEL
```

---

## 📋 Configuration via appsettings.json

Vous pouvez aussi configurer le mode via `appsettings.json`:

```json
{
  "KeySecurityAI": {
	"OperationalMode": "Real",  // "Real" ou "Demonstration"
	"EnableActionExecution": true,
	"EnableETWCollection": true,
	"QuarantineDirectory": "C:\\KeySecurityAI\\Quarantine",
	"LogLevel": "Information"
  }
}
```

Puis dans le code:

```csharp
var config = builder.Configuration.GetSection("KeySecurityAI");
var mode = config["OperationalMode"] == "Real" 
	? ActionExecutorFactory.OperationalMode.Real 
	: ActionExecutorFactory.OperationalMode.Demonstration;

var actionExecutor = ActionExecutorFactory.CreateActionExecutor(
	engine: policyEngine,
	policyService: policyService,
	mode: mode);
```

---

## ✅ Fonctionnalités en Mode RÉEL

### 1. **Exécution d'Actions**
- ✅ Quarantaine de fichiers (`QuarantineFile`)
- ✅ Terminer processus (`TerminateProcess`)
- ✅ Bloquer connexions réseau (`BlockNetworkConnection`)
- ✅ Désactiver autorun (`DisableAutorun`)
- ✅ Supprimer entrées registre (`RemoveRegistryEntry`)
- ✅ Réactiver Windows Defender (`EnableWindowsDefender`)
- ✅ Supprimer fichiers (`DeleteFile`)

### 2. **Collecte ETW**
- ✅ Événements de création de processus (Event ID 4688)
- ✅ Événements de terminaison (Event ID 4689)
- ✅ Accès au registre (Event ID 4657)
- ✅ Connexions réseau (Event ID 5156, 5157)
- ✅ Authentification (Event ID 4648)
- ✅ Processus actifs via Process Monitor

---

## ⚠️ Prérequis pour le Mode RÉEL

### Permissions requises:
1. **Administrator** (Administrateur local)
   - Pour accéder aux Event Logs
   - Pour terminer des processus
   - Pour modifier le registre

2. **Windows ETW** activé
   - Audit de sécurité activé dans Group Policy
   - Event Log suffisamment grand (minimum 20 MB)

3. **Dossier de quarantaine** accessible
   - `%APPDATA%\KeySecurityAI\Quarantine`

### Activation du Log d'Audit Windows:
```powershell
# Exécuter en tant qu'Admin
auditpol /set /category:"Object Access" /success:enable /failure:enable
auditpol /set /category:"System" /success:enable /failure:enable
auditpol /set /category:"Logon/Logoff" /success:enable /failure:enable
```

---

## 🔄 Basculement Dynamique

Vous pouvez aussi basculer pendant l'exécution:

```csharp
public sealed class SecurityAgent
{
	private IActionExecutor _actionExecutor;

	public void SetOperationalMode(ActionExecutorFactory.OperationalMode mode)
	{
		// Arrêter le collecteur actuel
		_actionExecutor = ActionExecutorFactory.CreateActionExecutor(
			engine: _policyEngine,
			policyService: _policyService,
			mode: mode);

		Console.WriteLine($"[INFO] Mode opérationnel changé à: {mode}");
	}
}
```

---

## 📊 Comparaison des Modes

| Aspect | Démonstration | Réel |
|--------|---------------|------|
| **Quarantaine** | ✗ Simulée | ✅ Véritable |
| **Terminer processus** | ✗ Simulé | ✅ Réel |
| **Registre** | ✗ Simulé | ✅ Véritable |
| **Firewall** | ✗ Simulé | ✅ Véritable |
| **Collecte ETW** | ✗ Vide | ✅ Réelle |
| **Logs** | Stubs | Authentiques |
| **Performances** | Rapide | Plus lent |
| **Sécurité** | Zéro risque | Administrateur requis |

---

## 🚀 Lancer en Mode RÉEL

### Via ligne de commande:
```bash
dotnet run --project src/KeySecurity.Agent/KeySecurity.Agent.csproj -- --operational-mode Real
```

### Via Visual Studio:
1. Ouvrir `Properties/launchSettings.json`
2. Ajouter: `"commandLineArgs": "--operational-mode Real"`
3. Lancer le projet

### Via configuration:
```bash
export KEYSECURITY_MODE=Real
dotnet run
```

---

## ⚠️ Restrictions et Limitations

1. **Administrateur requis** pour le mode Réel
2. **Windows uniquement** (pas de support Linux/Mac)
3. **ETW nécessite Permission Administrateur**
4. **Certaines actions peuvent affecter la stabilité système**
5. **Windows Defender doit être activé pour certaines actions**

---

## 🔒 Sécurité et Bonnes Pratiques

1. ✅ Toujours tester d'abord en mode Démonstration
2. ✅ Vérifier les politiques avant d'activer le mode Réel
3. ✅ Logger toutes les actions réalisées
4. ✅ Implémenter une approbation utilisateur
5. ✅ Faire des sauvegardes avant activation
6. ✅ Monitorer les performances système

---

## 🎓 Code Exemple Complet

```csharp
// Program.cs - Configuration complète
var builder = Host.CreateDefaultBuilder(args)
	.ConfigureServices((context, services) =>
	{
		var operationalMode = context.Configuration["OperationalMode"] ?? "Demonstration";

		// Enregistrer le moteur de politique
		services.AddSingleton<IPolicyEngine, PolicyEngine>();
		services.AddSingleton<IPolicyService, PolicyService>();

		// Enregistrer l'exécuteur d'actions avec le mode choisi
		services.AddSingleton<IActionExecutor>(sp =>
		{
			var mode = operationalMode == "Real" 
				? ActionExecutorFactory.OperationalMode.Real
				: ActionExecutorFactory.OperationalMode.Demonstration;

			return ActionExecutorFactory.CreateActionExecutor(
				engine: sp.GetRequiredService<IPolicyEngine>(),
				policyService: sp.GetRequiredService<IPolicyService>(),
				mode: mode);
		});

		// Enregistrer le collecteur de télémétrie
		services.AddSingleton<IEndpointTelemetryCollector>(sp =>
		{
			var collectorMode = operationalMode == "Real"
				? TelemetryCollectorFactory.CollectorMode.WindowsETW
				: TelemetryCollectorFactory.CollectorMode.Unavailable;

			return TelemetryCollectorFactory.CreateCollector(
				hostId: Environment.MachineName,
				mode: collectorMode);
		});

		// Ajouter le service de sécurité
		services.AddHostedService<SecurityAgentService>();
	});

var host = builder.Build();
await host.RunAsync();
```

---

**Généré par**: Copilot
**Date**: 2 décembre 2026
**Statut**: Mode Hybride - Transition Démo → Production
