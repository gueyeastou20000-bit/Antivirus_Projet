using System.Diagnostics;
using System.Security;
using System.Text;

namespace KeySecurity.Sandbox;

/// <summary>
/// Backend d'isolation basé sur Windows Sandbox (Windows 10/11 Pro, Entreprise ou Éducation, fonctionnalité activée).
/// Réseau coupé, presse-papiers et imprimantes désactivés, dossier de l'échantillon en lecture seule.
/// Le seul dossier inscriptible par la machine isolée est un dossier temporaire dédié aux résultats.
/// result.json est traité comme une donnée non fiable : lu avec une taille maximale, jamais exécuté.
/// </summary>
public sealed class WindowsSandboxBackend : IIsolationBackend
{
    private const string ExecutablePath = @"C:\Windows\System32\WindowsSandbox.exe";
    private const long MaxResultBytes = 1024 * 1024;
    private static readonly string[] SandboxProcessNames = { "WindowsSandbox", "WindowsSandboxClient", "WindowsSandboxRemoteSession" };

    private readonly TimeSpan _bootAndShutdownAllowance;

    public WindowsSandboxBackend(TimeSpan? bootAndShutdownAllowance = null)
    {
        _bootAndShutdownAllowance = bootAndShutdownAllowance ?? TimeSpan.FromMinutes(3);
    }

    public static bool IsAvailable => OperatingSystem.IsWindows() && File.Exists(ExecutablePath);

    public async Task<BehaviorObservation?> RunAsync(IsolationRun run, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(run);
        if (!IsAvailable || IsSandboxRunning())
            return null; // ne jamais interférer avec un Windows Sandbox déjà ouvert par l'utilisateur

        var workDir = Directory.CreateTempSubdirectory("keysecurity-wsb-").FullName;
        var inDir = Path.Combine(workDir, "in");
        var outDir = Path.Combine(workDir, "out");
        Directory.CreateDirectory(inDir);
        Directory.CreateDirectory(outDir);

        var started = false;
        try
        {
            File.Copy(run.SamplePath, Path.Combine(inDir, run.RunFileName), overwrite: true);
            // BOM UTF-8 : indispensable pour que PowerShell 5.1 lise correctement le script.
            File.WriteAllText(Path.Combine(inDir, "observe.ps1"), GuestScript.Content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));

            var wsbPath = Path.Combine(workDir, "run.wsb");
            File.WriteAllText(wsbPath, BuildConfiguration(inDir, outDir, run), Encoding.UTF8);

            var startInfo = new ProcessStartInfo(ExecutablePath) { UseShellExecute = false };
            startInfo.ArgumentList.Add(wsbPath);
            using var launcher = Process.Start(startInfo);
            started = launcher is not null;
            if (!started)
                return null;

            var resultPath = Path.Combine(outDir, "result.json");
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(run.Duration + _bootAndShutdownAllowance);
            try
            {
                while (!File.Exists(resultPath))
                    await Task.Delay(1000, timeout.Token);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                return null; // délai dépassé : pas de résultat
            }

            await WaitForSandboxToCloseAsync(TimeSpan.FromSeconds(30), ct);

            var info = new FileInfo(resultPath);
            if (info.Length > MaxResultBytes)
                return null;
            var json = await File.ReadAllTextAsync(resultPath, ct);
            return BehaviorObservation.TryParse(json, out var observation) ? observation : null;
        }
        finally
        {
            if (started)
                StopSandbox();
            try { Directory.Delete(workDir, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    /// <summary>Génère le fichier .wsb. Public pour pouvoir être vérifié par les tests.</summary>
    public static string BuildConfiguration(string inDir, string outDir, IsolationRun run)
    {
        var seconds = Math.Max(5, (int)run.Duration.TotalSeconds);
        var command = $"powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\\ks\\in\\observe.ps1 " +
                      $"-Sample C:\\ks\\in\\{run.RunFileName} -Out C:\\ks\\out -Seconds {seconds}";

        return $"""
<Configuration>
  <VGpu>Disable</VGpu>
  <Networking>Disable</Networking>
  <ClipboardRedirection>Disable</ClipboardRedirection>
  <PrinterRedirection>Disable</PrinterRedirection>
  <AudioInput>Disable</AudioInput>
  <VideoInput>Disable</VideoInput>
  <ProtectedClient>Enable</ProtectedClient>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>{SecurityElement.Escape(inDir)}</HostFolder>
      <SandboxFolder>C:\ks\in</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>{SecurityElement.Escape(outDir)}</HostFolder>
      <SandboxFolder>C:\ks\out</SandboxFolder>
      <ReadOnly>false</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>{SecurityElement.Escape(command)}</Command>
  </LogonCommand>
</Configuration>
""";
    }

    private static bool IsSandboxRunning() =>
        SandboxProcessNames.Any(name => Process.GetProcessesByName(name).Length > 0);

    private static async Task WaitForSandboxToCloseAsync(TimeSpan maxWait, CancellationToken ct)
    {
        var until = DateTime.UtcNow + maxWait;
        while (IsSandboxRunning() && DateTime.UtcNow < until)
            await Task.Delay(1000, ct);
    }

    private static void StopSandbox()
    {
        foreach (var name in SandboxProcessNames)
        {
            foreach (var process in Process.GetProcessesByName(name))
            {
                try { process.Kill(entireProcessTree: true); }
                catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception) { }
                finally { process.Dispose(); }
            }
        }
    }
}
