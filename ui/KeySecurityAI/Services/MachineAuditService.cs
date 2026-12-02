using System.Diagnostics;
using System.Net;
using System.Text.RegularExpressions;

namespace KeySecurityAI.Services;

public sealed record ProcessSnapshot(
    int ProcessId,
    string Name,
    string? Path,
    string StartTime,
    string Status);

public sealed record NetworkSnapshot(
    string Protocol,
    string LocalEndpoint,
    string RemoteEndpoint,
    string State,
    int ProcessId,
    string ProcessName,
    bool IsListening,
    bool IsExternallyReachable);

public sealed record MachineAuditFinding(
    string Severity,
    string Category,
    string Title,
    string Evidence,
    string Recommendation);

public sealed record MachineAuditReport(
    DateTimeOffset CollectedAt,
    string HostName,
    IReadOnlyList<ProcessSnapshot> Processes,
    IReadOnlyList<NetworkSnapshot> NetworkConnections,
    IReadOnlyList<MachineAuditFinding> Findings,
    string? LimitationNote);

/// <summary>
/// Collecte locale Windows en lecture seule. Cette classe ne termine aucun processus,
/// ne modifie aucun pare-feu et ne déclare pas automatiquement un malware.
/// </summary>
public sealed class MachineAuditService
{
    private static readonly Regex NetstatLine = new(
        @"^\s*(TCP|TCP6)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\d+)\s*$",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    public async Task<MachineAuditReport> CollectAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var processes = await Task.Run(() => CollectProcesses(cancellationToken), cancellationToken);
        var networks = await Task.Run(() => CollectNetwork(processes, cancellationToken), cancellationToken);
        var findings = BuildFindings(networks);

        return new MachineAuditReport(
            DateTimeOffset.Now,
            Environment.MachineName,
            processes,
            networks,
            findings,
            "Instantané local en lecture seule : les processus protégés peuvent masquer leur chemin et netstat peut dépendre des droits Windows.");
    }

    private static IReadOnlyList<ProcessSnapshot> CollectProcesses(CancellationToken cancellationToken)
    {
        var result = new List<ProcessSnapshot>();
        Process[] processes;
        try
        {
            processes = Process.GetProcesses();
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            return [new ProcessSnapshot(0, "Collecte indisponible", null, "", ex.Message)];
        }

        foreach (var process in processes.OrderBy(p => p.ProcessName, StringComparer.OrdinalIgnoreCase).Take(400))
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                string? path = null;
                try { path = process.MainModule?.FileName; } catch { }
                var start = "inaccessible";
                try { start = process.StartTime.ToString("yyyy-MM-dd HH:mm:ss"); } catch { }
                result.Add(new ProcessSnapshot(process.Id, process.ProcessName, path, start, "running"));
            }
            catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
            {
                result.Add(new ProcessSnapshot(process.Id, "inaccessible", null, "", ex.Message));
            }
            finally
            {
                process.Dispose();
            }
        }
        return result;
    }

    private static IReadOnlyList<NetworkSnapshot> CollectNetwork(
        IReadOnlyList<ProcessSnapshot> processes,
        CancellationToken cancellationToken)
    {
        var processNames = processes.ToDictionary(p => p.ProcessId, p => p.Name);
        var result = new List<NetworkSnapshot>();
        try
        {
            using var command = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = "netstat.exe",
                    Arguments = "-ano -p TCP",
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    CreateNoWindow = true,
                }
            };
            command.Start();
            while (!command.StandardOutput.EndOfStream)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var line = command.StandardOutput.ReadLine();
                if (line is null) continue;
                var match = NetstatLine.Match(line);
                if (!match.Success || !int.TryParse(match.Groups[5].Value, out var pid)) continue;

                var local = match.Groups[2].Value;
                var remote = match.Groups[3].Value;
                var state = match.Groups[4].Value.ToUpperInvariant();
                var listening = state == "LISTENING";
                var externallyReachable = listening && (local.StartsWith("0.0.0.0:", StringComparison.OrdinalIgnoreCase) || local.StartsWith("[::]:", StringComparison.OrdinalIgnoreCase));
                result.Add(new NetworkSnapshot(
                    match.Groups[1].Value,
                    local,
                    remote,
                    state,
                    pid,
                    processNames.GetValueOrDefault(pid, "unknown"),
                    listening,
                    externallyReachable));
            }
            command.WaitForExit(3000);
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or System.IO.IOException)
        {
            result.Add(new NetworkSnapshot("TCP", "unavailable", "", "ERROR", 0, ex.Message, false, false));
        }
        return result;
    }

    private static IReadOnlyList<MachineAuditFinding> BuildFindings(IReadOnlyList<NetworkSnapshot> networks)
    {
        var findings = new List<MachineAuditFinding>();
        foreach (var connection in networks.Where(n => n.IsExternallyReachable).Take(50))
        {
            findings.Add(new MachineAuditFinding(
                "À examiner",
                "Réseau",
                $"Port TCP exposé : {connection.LocalEndpoint}",
                $"Processus {connection.ProcessName} (PID {connection.ProcessId}), état {connection.State}.",
                "Vérifier que le service est attendu et appliquer une règle pare-feu si cette exposition n'est pas nécessaire."));
        }
        if (findings.Count == 0)
        {
            findings.Add(new MachineAuditFinding(
                "Information",
                "Audit",
                "Aucun port TCP exposé détecté par cet instantané",
                "La collecte netstat n'a pas trouvé de socket LISTENING sur 0.0.0.0 ou [::].",
                "Relancer l'audit et compléter avec les règles pare-feu Windows pour une conclusion exhaustive."));
        }
        return findings;
    }
}
