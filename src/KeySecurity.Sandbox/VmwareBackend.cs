using System.Diagnostics;
using System.Globalization;
using System.Text;

namespace KeySecurity.Sandbox;

public sealed record VmrunResult(int ExitCode, string Output);

/// <summary>Exécution de commandes vmrun. Interface séparée pour pouvoir tester l'enchaînement sans VMware.</summary>
public interface IVmrunRunner
{
    Task<VmrunResult> RunAsync(IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct);
}

public sealed class VmrunProcessRunner : IVmrunRunner
{
    private readonly string _vmrunPath;

    public VmrunProcessRunner(string vmrunPath)
    {
        _vmrunPath = vmrunPath ?? throw new ArgumentNullException(nameof(vmrunPath));
    }

    public async Task<VmrunResult> RunAsync(IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct)
    {
        var startInfo = new ProcessStartInfo(_vmrunPath)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        foreach (var argument in arguments)
            startInfo.ArgumentList.Add(argument);

        using var process = Process.Start(startInfo) ?? throw new InvalidOperationException("vmrun n'a pas pu démarrer.");
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
        linked.CancelAfter(timeout);

        var output = process.StandardOutput.ReadToEndAsync(linked.Token);
        var error = process.StandardError.ReadToEndAsync(linked.Token);
        try
        {
            await process.WaitForExitAsync(linked.Token);
        }
        catch (OperationCanceledException)
        {
            try { process.Kill(entireProcessTree: true); } catch (InvalidOperationException) { }
            throw;
        }
        return new VmrunResult(process.ExitCode, ((await output) + (await error)).Trim());
    }
}

public sealed class VmwareBackendOptions
{
    public string VmrunPath { get; init; } = @"C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe";

    /// <summary>Chemin du fichier .vmx de la machine virtuelle d'analyse.</summary>
    public required string VmxPath { get; init; }

    /// <summary>Instantané propre auquel la machine est restaurée avant ET après chaque analyse.</summary>
    public string SnapshotName { get; init; } = "clean";

    /// <summary>ws pour VMware Workstation, player pour VMware Player.</summary>
    public string HostType { get; init; } = "ws";

    public required string GuestUser { get; init; }
    public required string GuestPassword { get; init; }

    public string GuestPowerShellPath { get; init; } = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";

    /// <summary>Délai maximal d'une commande vmrun ordinaire.</summary>
    public TimeSpan CommandTimeout { get; init; } = TimeSpan.FromMinutes(2);

    /// <summary>Délai laissé à la machine pour démarrer et que les VMware Tools répondent.</summary>
    public TimeSpan BootAllowance { get; init; } = TimeSpan.FromMinutes(3);
}

/// <summary>
/// Backend d'isolation basé sur une machine virtuelle VMware pilotée par vmrun.
/// Séquence : restauration de l'instantané propre, démarrage, copie de l'échantillon et du script d'observation,
/// exécution du script, récupération de result.json, arrêt, nouvelle restauration de l'instantané.
///
/// Prérequis (à garantir par la personne qui configure la machine, le code ne peut pas les vérifier) :
///  - carte réseau déconnectée dans l'instantané, ni dossiers partagés, ni glisser-déposer, ni presse-papiers partagé ;
///  - VMware Tools installés ; compte invité avec mot de passe ;
///  - le mot de passe invité transite par la ligne de commande de vmrun : utiliser un compte dédié sans autre usage.
/// result.json est traité comme une donnée non fiable : taille limitée, jamais exécuté.
/// </summary>
public sealed class VmwareBackend : IIsolationBackend
{
    private const string GuestRoot = @"C:\ks";
    private const long MaxResultBytes = 1024 * 1024;

    private readonly VmwareBackendOptions _options;
    private readonly IVmrunRunner _runner;

    public VmwareBackend(VmwareBackendOptions options, IVmrunRunner? runner = null)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _runner = runner ?? new VmrunProcessRunner(options.VmrunPath);
    }

    public static bool IsConfigured(VmwareBackendOptions options) =>
        options is not null && File.Exists(options.VmrunPath) && File.Exists(options.VmxPath);

    public async Task<BehaviorObservation?> RunAsync(IsolationRun run, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(run);
        var workDir = Directory.CreateTempSubdirectory("keysecurity-vmw-").FullName;
        var started = false;
        try
        {
            var hostScript = Path.Combine(workDir, "observe.ps1");
            // BOM UTF-8 : indispensable pour que PowerShell 5.1 lise correctement le script.
            File.WriteAllText(hostScript, GuestScript.Content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
            var hostResult = Path.Combine(workDir, "result.json");

            var guestIn = GuestRoot + @"\in";
            var guestOut = GuestRoot + @"\out";
            var guestSample = guestIn + @"\" + run.RunFileName;
            var guestScript = guestIn + @"\observe.ps1";
            var guestResult = guestOut + @"\result.json";
            var seconds = Math.Max(5, (int)run.Duration.TotalSeconds);
            var vmx = _options.VmxPath;

            if (!await SucceedsAsync(_options.CommandTimeout, ct, "revertToSnapshot", vmx, _options.SnapshotName))
                return null;
            if (!await SucceedsAsync(_options.CommandTimeout, ct, "start", vmx, "nogui"))
                return null;
            started = true;

            if (!await WaitForGuestAsync(ct))
                return null;

            foreach (var directory in new[] { GuestRoot, guestIn, guestOut })
                if (!await SucceedsAsync(_options.CommandTimeout, ct, "createDirectoryInGuest", vmx, directory))
                    return null;

            if (!await SucceedsAsync(_options.CommandTimeout, ct, "copyFileFromHostToGuest", vmx, run.SamplePath, guestSample)
                || !await SucceedsAsync(_options.CommandTimeout, ct, "copyFileFromHostToGuest", vmx, hostScript, guestScript))
                return null;

            var executionTimeout = run.Duration + _options.CommandTimeout;
            if (!await SucceedsAsync(executionTimeout, ct, "runProgramInGuest", vmx, _options.GuestPowerShellPath,
                    "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", guestScript,
                    "-Sample", guestSample, "-Out", guestOut,
                    "-Seconds", seconds.ToString(CultureInfo.InvariantCulture), "-NoShutdown"))
                return null;

            if (!await SucceedsAsync(_options.CommandTimeout, ct, "copyFileFromGuestToHost", vmx, guestResult, hostResult))
                return null;

            var info = new FileInfo(hostResult);
            if (!info.Exists || info.Length > MaxResultBytes)
                return null;
            var json = await File.ReadAllTextAsync(hostResult, ct);
            return BehaviorObservation.TryParse(json, out var observation) ? observation : null;
        }
        finally
        {
            if (started)
            {
                // Nettoyage sans dépendre du jeton d'annulation : la machine doit toujours revenir à l'état propre.
                await QuietAsync("stop", _options.VmxPath, "hard");
                await QuietAsync("revertToSnapshot", _options.VmxPath, _options.SnapshotName);
            }
            try { Directory.Delete(workDir, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    private List<string> BuildArguments(string command, string[] arguments)
    {
        var list = new List<string>
        {
            "-T", _options.HostType,
            "-gu", _options.GuestUser,
            "-gp", _options.GuestPassword,
            command
        };
        list.AddRange(arguments);
        return list;
    }

    private async Task<bool> SucceedsAsync(TimeSpan timeout, CancellationToken ct, string command, params string[] arguments)
    {
        try
        {
            var result = await _runner.RunAsync(BuildArguments(command, arguments), timeout, ct);
            return result.ExitCode == 0;
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return false; // délai dépassé
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or IOException)
        {
            return false; // vmrun introuvable ou inutilisable
        }
    }

    private async Task QuietAsync(string command, params string[] arguments)
    {
        try
        {
            await _runner.RunAsync(BuildArguments(command, arguments), TimeSpan.FromMinutes(1), CancellationToken.None);
        }
        catch (Exception ex) when (ex is OperationCanceledException or InvalidOperationException
            or System.ComponentModel.Win32Exception or IOException)
        {
            // rien de plus à faire : l'opérateur devra restaurer l'instantané à la main
        }
    }

    /// <summary>Les commandes dans l'invité ne marchent qu'une fois les VMware Tools démarrés : on réessaie jusqu'au délai.</summary>
    private async Task<bool> WaitForGuestAsync(CancellationToken ct)
    {
        var deadline = DateTime.UtcNow + _options.BootAllowance;
        while (true)
        {
            if (await SucceedsAsync(TimeSpan.FromSeconds(30), ct, "listProcessesInGuest", _options.VmxPath))
                return true;
            if (DateTime.UtcNow >= deadline)
                return false;
            await Task.Delay(TimeSpan.FromSeconds(3), ct);
        }
    }
}
