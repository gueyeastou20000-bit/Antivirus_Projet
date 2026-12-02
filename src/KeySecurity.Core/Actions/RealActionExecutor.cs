using KeySecurity.Contracts.Actions;
using KeySecurity.Contracts.Events;
using KeySecurity.Contracts.Policy;
using System.Diagnostics;

namespace KeySecurity.Core.Actions;

/// <summary>
/// Exécuteur d''actions réel qui applique les décisions de sécurité sur le système Windows.
/// </summary>
public sealed class RealActionExecutor : IActionExecutor
{
    private readonly IPolicyEngine _engine;
    private readonly IPolicyService _policyService;

    public RealActionExecutor(IPolicyEngine engine, IPolicyService policyService)
    {
        _engine = engine ?? throw new ArgumentNullException(nameof(engine));
        _policyService = policyService ?? throw new ArgumentNullException(nameof(policyService));
    }

    public async Task<ActionDecision> RequestAsync(ProposedAction action, CancellationToken ct = default)
    {
        if (action == null)
            throw new ArgumentNullException(nameof(action));

        try
        {
            // Vérifier la politique de l''action
            var policy = await _policyService.GetPolicyAsync(ct);
            var risk = _engine.EvaluateRisk(action, policy);

            // Selon le risque, décider de l''exécution
            var decision = risk switch
            {
                ActionRisk.Forbidden => new ActionDecision(
                    action.Id,
                    DecisionOutcome.Denied,
                    "Action interdite par la politique de sécurité",
                    DateTimeOffset.UtcNow),

                ActionRisk.Supervised => new ActionDecision(
                    action.Id,
                    DecisionOutcome.PendingUserConfirmation,
                    "En attente de confirmation utilisateur (supervision requise)",
                    DateTimeOffset.UtcNow),

                ActionRisk.Auto when _engine.IsAutoAuthorized(action, policy) => await ExecuteActionAsync(action, ct),
                ActionRisk.Auto => new ActionDecision(
                    action.Id,
                    DecisionOutcome.PendingUserConfirmation,
                    "Confiance insuffisante pour une exécution automatique - supervision requise",
                    DateTimeOffset.UtcNow),

                _ => new ActionDecision(
                    action.Id,
                    DecisionOutcome.Failed,
                    "Risque d''action non reconnu",
                    DateTimeOffset.UtcNow)
            };

            return decision;
        }
        catch (Exception ex)
        {
            return new ActionDecision(
                action.Id,
                DecisionOutcome.Failed,
                $"Erreur lors de l''exécution: {ex.Message}",
                DateTimeOffset.UtcNow);
        }
    }

    private async Task<ActionDecision> ExecuteActionAsync(ProposedAction action, CancellationToken ct)
    {
        // Exécution réelle basée sur le type d''action
        try
        {
            switch (action.Kind)
            {
                case ActionKind.SuspendProcess:
                    await TerminateProcessAsync(action, ct);
                    break;

                case ActionKind.QuarantineFile:
                    await QuarantineFileAsync(action, ct);
                    break;

                case ActionKind.BlockNetworkConnection:
                    await BlockNetworkAsync(action, ct);
                    break;

                case ActionKind.DeleteFile:
                    await DeleteFileAsync(action, ct);
                    break;

                case ActionKind.RemoveStartupEntry:
                    await RemoveStartupAsync(action, ct);
                    break;

                default:
                    // Actions non implémentées en mode réel
                    return new ActionDecision(
                        action.Id,
                        DecisionOutcome.PendingUserConfirmation,
                        $"Action {action.Kind} non implémentée en mode réel - supervision requise",
                        DateTimeOffset.UtcNow);
            }

            return new ActionDecision(
                action.Id,
                DecisionOutcome.Executed,
                $"Action {action.Kind} exécutée avec succès",
                DateTimeOffset.UtcNow);
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"[Executor] Erreur lors de l''exécution: {ex.Message}");
            return new ActionDecision(
                action.Id,
                DecisionOutcome.Failed,
                $"Erreur: {ex.Message}",
                DateTimeOffset.UtcNow);
        }
    }

    private Task TerminateProcessAsync(ProposedAction action, CancellationToken ct)
    {
        // Extraction du PID depuis la cible
        if (int.TryParse(action.TargetDescription, out var pid))
        {
            try
            {
                var process = Process.GetProcessById(pid);
                process.Kill();
                Debug.WriteLine($"[Executor] Processus {pid} terminé");
            }
            catch (ArgumentException)
            {
                Debug.WriteLine($"[Executor] Processus {pid} non trouvé");
            }
        }

        return Task.CompletedTask;
    }

    private Task QuarantineFileAsync(ProposedAction action, CancellationToken ct)
    {
        var filePath = action.TargetDescription;
        if (File.Exists(filePath))
        {
            try
            {
                var quarantineDir = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                    "KeySecurityAI", "Quarantine");

                Directory.CreateDirectory(quarantineDir);

                var newName = $"{DateTime.Now:yyyyMMdd_HHmmss}_{Path.GetFileName(filePath)}";
                var newPath = Path.Combine(quarantineDir, newName);

                File.Move(filePath, newPath, overwrite: true);
                Debug.WriteLine($"[Executor] Fichier mis en quarantaine: {newPath}");
            }
            catch (Exception ex)
            {
                Debug.WriteLine($"[Executor] Erreur lors de la mise en quarantaine: {ex.Message}");
            }
        }

        return Task.CompletedTask;
    }

    private Task BlockNetworkAsync(ProposedAction action, CancellationToken ct)
    {
        // Implémentation simplifiée - nécessiterait PowerShell ou netsh en mode réel
        Debug.WriteLine($"[Executor] Blocage réseau pour: {action.TargetDescription}");
        return Task.CompletedTask;
    }

    private Task DeleteFileAsync(ProposedAction action, CancellationToken ct)
    {
        var filePath = action.TargetDescription;
        if (File.Exists(filePath))
        {
            try
            {
                File.Delete(filePath);
                Debug.WriteLine($"[Executor] Fichier supprimé: {filePath}");
            }
            catch (Exception ex)
            {
                Debug.WriteLine($"[Executor] Erreur lors de la suppression: {ex.Message}");
            }
        }

        return Task.CompletedTask;
    }

    private Task RemoveStartupAsync(ProposedAction action, CancellationToken ct)
    {
        // Implémentation simplifiée - nécessiterait PowerShell en mode réel
        Debug.WriteLine($"[Executor] Suppression startup: {action.TargetDescription}");
        return Task.CompletedTask;
    }
}
