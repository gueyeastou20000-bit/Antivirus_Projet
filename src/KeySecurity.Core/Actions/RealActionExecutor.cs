using System.Diagnostics;
using KeySecurity.Contracts.Actions;
using KeySecurity.Contracts.Policy;

namespace KeySecurity.Core.Actions;

/// <summary>
/// Exécuteur d'actions réel qui applique les décisions de sécurité sur le système Windows.
/// </summary>
public sealed class RealActionExecutor(IPolicyEngine engine, IPolicyService policyService) : IActionExecutor
{
    public async Task<ActionDecision> RequestAsync(ProposedAction action, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(action);
        ct.ThrowIfCancellationRequested();

        var policy = await policyService.GetPolicyAsync(ct);
        var risk = engine.EvaluateRisk(action, policy);

        // Vérifier si l'action est interdite par la politique
        if (risk == ActionRisk.Forbidden)
        {
            return new(action.Id, DecisionOutcome.Denied, "Action interdite par la politique de sécurité.", DateTimeOffset.UtcNow);
        }

        // Vérifier si une approbation utilisateur est requise
        if (!engine.IsAutoAuthorized(action, policy))
        {
            return new(action.Id, DecisionOutcome.PendingUserConfirmation, 
                $"Approbation utilisateur requise pour: {action.ActionType}", DateTimeOffset.UtcNow);
        }

        // ✅ MAINTENANT: Exécuter l'action réelle
        try
        {
            await ExecuteActionAsync(action, ct);
            return new(action.Id, DecisionOutcome.Executed, $"Action exécutée: {action.ActionType}", DateTimeOffset.UtcNow);
        }
        catch (Exception ex)
        {
            return new(action.Id, DecisionOutcome.Failed, 
                $"Erreur d'exécution: {ex.Message}", DateTimeOffset.UtcNow);
        }
    }

    private async Task ExecuteActionAsync(ProposedAction action, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(action);
        ct.ThrowIfCancellationRequested();

        switch (action.ActionType)
        {
            case "QuarantineFile":
                await QuarantineFileAsync(action.Target, ct);
                break;

            case "TerminateProcess":
                await TerminateProcessAsync(action.Target, ct);
                break;

            case "BlockNetworkConnection":
                await BlockNetworkConnectionAsync(action.Target, ct);
                break;

            case "DisableAutorun":
                await DisableAutorunAsync(action.Target, ct);
                break;

            case "RemoveRegistryEntry":
                await RemoveRegistryEntryAsync(action.Target, ct);
                break;

            case "EnableWindowsDefender":
                await EnableWindowsDefenderAsync(ct);
                break;

            case "DeleteFile":
                await DeleteFileAsync(action.Target, ct);
                break;

            default:
                throw new NotSupportedException($"Type d'action non supporté: {action.ActionType}");
        }
    }

    private async Task QuarantineFileAsync(string filePath, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(filePath))
            throw new ArgumentException("Le chemin du fichier est requis.", nameof(filePath));

        if (!File.Exists(filePath))
            throw new FileNotFoundException($"Fichier introuvable: {filePath}");

        ct.ThrowIfCancellationRequested();

        // Créer dossier de quarantaine
        var quarantineDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "KeySecurityAI", "Quarantine");

        Directory.CreateDirectory(quarantineDir);

        // Déplacer le fichier en quarantaine
        var fileName = Path.GetFileName(filePath);
        var timestamp = DateTimeOffset.UtcNow.ToString("yyyyMMdd_HHmmss");
        var quarantinePath = Path.Combine(quarantineDir, $"{timestamp}_{fileName}");

        await Task.Run(() =>
        {
            if (File.Exists(quarantinePath))
                File.Delete(quarantinePath);
            File.Move(filePath, quarantinePath);
        }, ct);

        Debug.WriteLine($"[SECURITY] Fichier mis en quarantaine: {filePath} → {quarantinePath}");
    }

    private async Task TerminateProcessAsync(string processIdentifier, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(processIdentifier))
            throw new ArgumentException("L'identifiant du processus est requis.", nameof(processIdentifier));

        ct.ThrowIfCancellationRequested();

        Process? targetProcess = null;

        try
        {
            // Essayer d'interpréter comme PID (processus)
            if (int.TryParse(processIdentifier, out int pid))
            {
                targetProcess = Process.GetProcessById(pid);
            }
            else
            {
                // Chercher par nom
                var processes = Process.GetProcessesByName(Path.GetFileNameWithoutExtension(processIdentifier));
                if (processes.Length > 0)
                    targetProcess = processes[0];
            }

            if (targetProcess == null)
                throw new ProcessNotFound($"Processus introuvable: {processIdentifier}");

            // Terminer le processus
            await Task.Run(() =>
            {
                targetProcess.Kill(true); // true = forcer la terminaison avec tous les enfants
                targetProcess.WaitForExit(5000);
            }, ct);

            Debug.WriteLine($"[SECURITY] Processus terminé: {targetProcess.ProcessName} (PID: {targetProcess.Id})");
        }
        finally
        {
            targetProcess?.Dispose();
        }
    }

    private async Task BlockNetworkConnectionAsync(string connectionTarget, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(connectionTarget))
            throw new ArgumentException("La cible réseau est requise.", nameof(connectionTarget));

        ct.ThrowIfCancellationRequested();

        // Utiliser netsh pour ajouter une règle firewall
        await Task.Run(() =>
        {
            var psi = new ProcessStartInfo
            {
                FileName = "netsh",
                Arguments = $"advfirewall firewall add rule name=\"Block-{Guid.NewGuid()}\" dir=out action=block remoteip={connectionTarget}",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };

            using (var process = Process.Start(psi))
            {
                process?.WaitForExit(10000);
            }
        }, ct);

        Debug.WriteLine($"[SECURITY] Connexion réseau bloquée: {connectionTarget}");
    }

    private async Task DisableAutorunAsync(string registryPath, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(registryPath))
            throw new ArgumentException("Le chemin du registre est requis.", nameof(registryPath));

        ct.ThrowIfCancellationRequested();

        await Task.Run(() =>
        {
            try
            {
                // Supprimer l'entrée de registre via PowerShell (sûr et autorisé)
                var psi = new ProcessStartInfo
                {
                    FileName = "powershell",
                    Arguments = $"-Command \"Remove-ItemProperty -Path '{registryPath}' -Force -ErrorAction SilentlyContinue\"",
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                };

                using (var process = Process.Start(psi))
                {
                    process?.WaitForExit(5000);
                }
            }
            catch (Exception ex)
            {
                Debug.WriteLine($"[SECURITY] Erreur suppression Autorun: {ex.Message}");
            }
        }, ct);

        Debug.WriteLine($"[SECURITY] Entrée Autorun supprimée: {registryPath}");
    }

    private async Task RemoveRegistryEntryAsync(string registryPath, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(registryPath))
            throw new ArgumentException("Le chemin du registre est requis.", nameof(registryPath));

        ct.ThrowIfCancellationRequested();

        await Task.Run(() =>
        {
            try
            {
                var psi = new ProcessStartInfo
                {
                    FileName = "powershell",
                    Arguments = $"-Command \"Remove-Item -Path 'Registry::{registryPath}' -Force -ErrorAction SilentlyContinue\"",
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                };

                using (var process = Process.Start(psi))
                {
                    process?.WaitForExit(5000);
                }
            }
            catch (Exception ex)
            {
                Debug.WriteLine($"[SECURITY] Erreur suppression registre: {ex.Message}");
            }
        }, ct);

        Debug.WriteLine($"[SECURITY] Entrée registre supprimée: {registryPath}");
    }

    private async Task EnableWindowsDefenderAsync(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        await Task.Run(() =>
        {
            try
            {
                var psi = new ProcessStartInfo
                {
                    FileName = "powershell",
                    Arguments = "-Command \"Set-MpPreference -DisableRealtimeMonitoring $false -Force\"",
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                };

                using (var process = Process.Start(psi))
                {
                    process?.WaitForExit(10000);
                }
            }
            catch (Exception ex)
            {
                Debug.WriteLine($"[SECURITY] Erreur activation Defender: {ex.Message}");
            }
        }, ct);

        Debug.WriteLine("[SECURITY] Windows Defender réactivé");
    }

    private async Task DeleteFileAsync(string filePath, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(filePath))
            throw new ArgumentException("Le chemin du fichier est requis.", nameof(filePath));

        if (!File.Exists(filePath))
            throw new FileNotFoundException($"Fichier introuvable: {filePath}");

        ct.ThrowIfCancellationRequested();

        await Task.Run(() =>
        {
            File.Delete(filePath);
        }, ct);

        Debug.WriteLine($"[SECURITY] Fichier supprimé: {filePath}");
    }
}

/// <summary>Exception lancée quand un processus n'est pas trouvé.</summary>
public sealed class ProcessNotFound : Exception
{
    public ProcessNotFound(string message) : base(message) { }
}
