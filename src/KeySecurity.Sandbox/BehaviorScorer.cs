using KeySecurity.Contracts.Sandbox;

namespace KeySecurity.Sandbox;

/// <summary>Transforme une observation de comportement en indicateurs pondérés.</summary>
public static class BehaviorScorer
{
    private static readonly HashSet<string> SuspiciousChildProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe",
        "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "schtasks.exe", "reg.exe"
    };

    public const int RansomwareCanaryThreshold = 5;
    public const int MassFileCreationThreshold = 100;

    public static IReadOnlyList<SandboxIndicator> Score(BehaviorObservation observation)
    {
        ArgumentNullException.ThrowIfNull(observation);
        var indicators = new List<SandboxIndicator>();
        if (!observation.Executed)
            return indicators;

        if (observation.CanaryFilesModified >= RansomwareCanaryThreshold)
            indicators.Add(new("ransomware_like_activity", 0.95,
                $"{observation.CanaryFilesModified} fichiers piège modifiés, renommés ou supprimés."));
        else if (observation.CanaryFilesModified > 0)
            indicators.Add(new("canary_files_modified", 0.60,
                $"{observation.CanaryFilesModified} fichier(s) piège altéré(s)."));

        if (observation.RunKeysAdded.Count > 0)
            indicators.Add(new("persistence_run_key", 0.60, "Ajout d'une entrée de démarrage dans le registre (Run)."));
        if (observation.ScheduledTasksAdded.Count > 0)
            indicators.Add(new("persistence_scheduled_task", 0.60, "Création d'une tâche planifiée."));
        if (observation.StartupFilesAdded.Count > 0)
            indicators.Add(new("persistence_startup_folder", 0.60, "Fichier déposé dans le dossier de démarrage."));

        var shells = observation.SpawnedProcesses
            .Select(p => p.Split('|')[0])
            .Where(name => SuspiciousChildProcesses.Contains(name))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        if (shells.Count > 0)
            indicators.Add(new("suspicious_child_process", 0.35, $"Processus enfants sensibles lancés : {string.Join(", ", shells)}."));

        if (observation.NetworkAttempts.Count > 0)
            indicators.Add(new("network_attempt", 0.30, "Tentative de connexion réseau alors que le réseau est coupé."));
        if (observation.DroppedExecutables.Count > 0)
            indicators.Add(new("dropped_executable", 0.40, "Création de fichiers exécutables ou de scripts."));
        if (observation.FilesCreatedCount > MassFileCreationThreshold)
            indicators.Add(new("mass_file_creation", 0.30, $"{observation.FilesCreatedCount} fichiers créés."));

        return indicators;
    }
}
