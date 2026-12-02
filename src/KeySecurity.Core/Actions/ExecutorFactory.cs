using KeySecurity.Contracts.Actions;
using KeySecurity.Contracts.Policy;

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
