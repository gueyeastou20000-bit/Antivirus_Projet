using KeySecurity.Contracts.Actions;
using KeySecurity.Contracts.Policy;
using KeySecurity.EDR.ProcessMonitoring;

namespace KeySecurity.Core.Actions;

/// <summary>
/// Factory pour créer les exécuteurs d'actions avec le mode approprié.
/// </summary>
public sealed class ActionExecutorFactory
{
    public enum OperationalMode
    {
        /// <summary>Mode démonstration - retourne les décisions sans les exécuter.</summary>
        Demonstration,

        /// <summary>Mode opérationnel réel - exécute les actions sur le système.</summary>
        Real
    }

    /// <summary>
    /// Crée un exécuteur d'actions en fonction du mode opérationnel.
    /// </summary>
    public static IActionExecutor CreateActionExecutor(
        IPolicyEngine engine,
        IPolicyService policyService,
        OperationalMode mode = OperationalMode.Demonstration)
    {
        if (engine == null) throw new ArgumentNullException(nameof(engine));
        if (policyService == null) throw new ArgumentNullException(nameof(policyService));

        return mode switch
        {
            OperationalMode.Real => new RealActionExecutor(engine, policyService),
            _ => new ActionExecutor(engine, policyService)
        };
    }
}

/// <summary>
/// Factory pour créer les collecteurs de télémétrie avec le mode approprié.
/// </summary>
public sealed class TelemetryCollectorFactory
{
    public enum CollectorMode
    {
        /// <summary>Pas de collecte - retourne un collecteur vide.</summary>
        Unavailable,

        /// <summary>Collecte réelle via ETW Windows.</summary>
        WindowsETW
    }

    /// <summary>
    /// Crée un collecteur de télémétrie endpoint en fonction du mode.
    /// </summary>
    public static IEndpointTelemetryCollector CreateCollector(
        string hostId = "localhost",
        CollectorMode mode = CollectorMode.Unavailable)
    {
        if (string.IsNullOrWhiteSpace(hostId))
            throw new ArgumentException("L'identifiant d'hôte est requis.", nameof(hostId));

        return mode switch
        {
            CollectorMode.WindowsETW => new WindowsETWCollector(hostId),
            _ => new UnavailableEndpointTelemetryCollector()
        };
    }
}
