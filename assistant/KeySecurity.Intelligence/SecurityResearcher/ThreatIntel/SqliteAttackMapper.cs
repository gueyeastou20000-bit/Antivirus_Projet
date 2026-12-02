using System.Text.RegularExpressions;
using KeySecurity.Intelligence.Core.Abstractions;
using KeySecurity.Intelligence.Core.Models;

namespace KeySecurity.Intelligence.SecurityResearcher.ThreatIntel;

/// <summary>
/// Service réel de correspondance MITRE ATT&amp;CK adossé à la base SQLite locale.
/// Ne fabrique jamais de technique : chaque correspondance est vérifiée dans SQLite et reliée à des indices observables.
/// </summary>
public sealed partial class SqliteAttackMapper : IAttackMapper
{
    private readonly ThreatIntelSqliteStore _store;

    [GeneratedRegex(@"\bT\d{4}(?:\.\d{3})?\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AttackIdRegex();

    public SqliteAttackMapper(ThreatIntelSqliteStore store)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
    }

    public bool IsConfigured => CheckConfiguredSync();

    public string ProviderName => ResolveProviderNameSync();

    public async Task<AttackMappingResult> MapAsync(
        IReadOnlyCollection<SecurityEvent> events,
        CorrelationResult? correlationResult = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(events);
        cancellationToken.ThrowIfCancellationRequested();

        var status = await _store.GetStatusAsync(cancellationToken);
        if (!status.Exists || status.AttackTechniqueCount == 0)
        {
            return new AttackMappingResult(
                IsAvailable: false,
                ProviderName: "SQLite MITRE ATT&CK (uninitialized)",
                Mappings: Array.Empty<AttackMappingReference>(),
                LimitationNote: "La base SQLite MITRE ATT&CK locale est absente ou vide ; aucune technique ATT&CK n'a été générée.");
        }

        var sourceInfo = status.DataSources
            .FirstOrDefault(s => string.Equals(s.SourceKey, MitreAttackStixImporter.SourceKey, StringComparison.OrdinalIgnoreCase));
        var providerLabel = sourceInfo is not null && !string.IsNullOrWhiteSpace(sourceInfo.Version)
            ? $"MITRE ATT&CK Enterprise {sourceInfo.Version} (SQLite)"
            : "MITRE ATT&CK Enterprise (SQLite)";

        var candidateMatches = new List<(string AttackId, Guid EventId, string Reason)>();

        foreach (var ev in events)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (ev is null)
                continue;

            CollectIndicatorsForEvent(ev, candidateMatches);
        }

        var techniqueCache = new Dictionary<string, AttackTechniqueRecord?>(StringComparer.OrdinalIgnoreCase);
        var groupedByTechnique = candidateMatches
            .GroupBy(m => m.AttackId.ToUpperInvariant());

        var mappings = new List<AttackMappingReference>();

        foreach (var group in groupedByTechnique)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var attackId = group.Key;

            if (!techniqueCache.TryGetValue(attackId, out var technique))
            {
                technique = await _store.GetTechniqueByAttackIdAsync(
                    attackId,
                    includeRevokedOrDeprecated: false,
                    cancellationToken: cancellationToken);
                techniqueCache[attackId] = technique;
            }

            if (technique is null)
                continue;

            var tacticLabel = technique.Tactics.Count > 0
                ? string.Join(", ", technique.Tactics)
                : "unknown";
            var relatedIds = group.Select(g => g.EventId).Distinct().ToArray();
            var reasons = group.Select(g => g.Reason).Distinct().Take(5);
            var urlSuffix = string.IsNullOrWhiteSpace(technique.Url) ? string.Empty : $" [{technique.Url}]";

            mappings.Add(new AttackMappingReference(
                TechniqueId: technique.AttackId,
                TechniqueName: technique.Name,
                Tactic: tacticLabel,
                SourceProvider: providerLabel,
                RelatedEventIds: relatedIds,
                Rationale: $"{string.Join(" ; ", reasons)}{urlSuffix}"));
        }

        var limitation = mappings.Count == 0
            ? "Aucune correspondance observable vérifiée dans le référentiel MITRE ATT&CK local pour les événements fournis."
            : null;

        return new AttackMappingResult(
            IsAvailable: true,
            ProviderName: providerLabel,
            Mappings: mappings.OrderBy(m => m.TechniqueId, StringComparer.OrdinalIgnoreCase).ToArray(),
            LimitationNote: limitation);
    }

    public Task<IReadOnlyList<AttackTechniqueRecord>> SearchTechniquesAsync(
        string query,
        string? tacticShortName = null,
        bool includeRevokedOrDeprecated = false,
        int limit = 25,
        CancellationToken cancellationToken = default) =>
        _store.SearchTechniquesAsync(query, tacticShortName, includeRevokedOrDeprecated, limit, cancellationToken);

    public Task<IReadOnlyList<AttackRelationshipRecord>> GetTechniqueRelationshipsAsync(
        string stixId,
        string? relationshipType = null,
        bool includeRevokedOrDeprecated = false,
        CancellationToken cancellationToken = default) =>
        _store.GetRelationshipsForObjectAsync(stixId, relationshipType, includeRevokedOrDeprecated, cancellationToken);

    private static void CollectIndicatorsForEvent(
        SecurityEvent ev,
        List<(string AttackId, Guid EventId, string Reason)> matches)
    {
        var proc = ev.ProcessName?.Trim() ?? string.Empty;
        var path = ev.FilePath?.Trim() ?? string.Empty;
        var eventType = ev.EventType?.Trim() ?? string.Empty;
        var desc = ev.Description?.Trim() ?? string.Empty;
        var cmdLine = GetProp(ev, "CommandLine", "commandLine", "CmdLine") ?? string.Empty;
        var indicators = GetProp(ev, "Indicators", "indicators") ?? string.Empty;
        var ruleId = GetProp(ev, "RuleId", "rule_id") ?? string.Empty;
        var remotePort = GetProp(ev, "RemotePort", "DestinationPort", "DstPort", "Port") ?? string.Empty;

        var combinedText = $"{eventType} {desc} {cmdLine} {indicators} {path}";

        // 1. Identifiant ATT&CK explicite dans les propriétés (vérifié ensuite dans SQLite)
        foreach (var explicitKey in new[] { "MitreTechniqueId", "TechniqueId", "AttackId", "mitre_technique" })
        {
            if (ev.Properties is not null && ev.Properties.TryGetValue(explicitKey, out var rawId) && !string.IsNullOrWhiteSpace(rawId))
            {
                foreach (Match match in AttackIdRegex().Matches(rawId))
                {
                    matches.Add((match.Value.ToUpperInvariant(), ev.EventId, $"Attribut explicite {explicitKey}={match.Value.ToUpperInvariant()}"));
                }
            }
        }

        // 2. Interpréteurs et exécution (T1059.*)
        if (ContainsAny(proc, "powershell.exe", "powershell", "pwsh.exe", "pwsh") ||
            ContainsAny(cmdLine, "powershell.exe", "pwsh.exe", "-encodedcommand", "-enc "))
        {
            matches.Add(("T1059.001", ev.EventId, $"Exécution PowerShell observée (Process='{proc}')"));
        }

        if (ContainsAny(proc, "cmd.exe") || ContainsAny(cmdLine, "cmd.exe /c", "cmd /c"))
        {
            matches.Add(("T1059.003", ev.EventId, $"Interpréteur Windows Command Shell observé (Process='{proc}')"));
        }

        if (ContainsAny(proc, "wscript.exe", "cscript.exe") ||
            path.EndsWith(".vbs", StringComparison.OrdinalIgnoreCase) ||
            path.EndsWith(".vbe", StringComparison.OrdinalIgnoreCase))
        {
            matches.Add(("T1059.005", ev.EventId, $"Exécution de script VBScript/WSH observée ('{proc}' / '{path}')"));
        }

        // 3. Proxies d'exécution binaire signée (T1218.*)
        if (ContainsAny(proc, "mshta.exe"))
            matches.Add(("T1218.005", ev.EventId, "Exécution via mshta.exe observée"));

        if (ContainsAny(proc, "regsvr32.exe"))
            matches.Add(("T1218.010", ev.EventId, "Exécution via regsvr32.exe observée"));

        if (ContainsAny(proc, "rundll32.exe"))
            matches.Add(("T1218.011", ev.EventId, "Exécution via rundll32.exe observée"));

        // 4. Persistance / Tâches planifiées / Services / Registre
        if (ContainsAny(proc, "schtasks.exe") || ContainsAny(combinedText, "persistence_scheduled_task", "schtasks"))
            matches.Add(("T1053.005", ev.EventId, "Création ou modification de tâche planifiée observée"));

        if (ContainsAny(combinedText, "persistence_run_key", "\\currentversion\\run", "\\currentversion\\runonce"))
            matches.Add(("T1547.001", ev.EventId, "Indicateur de persistance via clé Run/RunOnce du Registre"));

        if (string.Equals(ruleId, "AUDIT-RULE-SVC-001", StringComparison.OrdinalIgnoreCase) ||
            ContainsAny(combinedText, "unquoted", "non guillemeté"))
        {
            matches.Add(("T1574.009", ev.EventId, "Chemin de service non guillemeté avec espaces détecté par audit"));
        }

        if (ContainsAny(cmdLine, "sc create", "sc.exe create", "new-service"))
            matches.Add(("T1543.003", ev.EventId, "Création de service Windows observée en ligne de commande"));

        // 5. Accès aux identifiants / Injection / Impact / Transfert
        if (ContainsAny(combinedText, "lsass", "sekurlsa", "mimikatz", "credential dump"))
            matches.Add(("T1003.001", ev.EventId, "Indicateur d'accès à la mémoire LSASS / identifiants"));

        if (ContainsAny(combinedText, "pe_api_process_injection", "createremotethread", "writeprocessmemory", "process injection"))
            matches.Add(("T1055", ev.EventId, "Indicateur d'injection de processus observé"));

        if (ContainsAny(combinedText, "ransomware_like_activity", "canary_files_modified", "mass_file_creation"))
            matches.Add(("T1486", ev.EventId, "Activité de chiffrement massif / fichiers canaris détectée"));

        if (ContainsAny(cmdLine, "certutil", "-urlcache", "invoke-webrequest", "bitsadmin") ||
            (ev.Source == EventSource.Kdi && ContainsAny(combinedText, "source_non_https", "source_ip_literal", "pe_api_downloader")))
        {
            matches.Add(("T1105", ev.EventId, "Indicateur de transfert ou téléchargement d'outil/charge utile"));
        }

        // 6. Services distants (RDP / SMB)
        if (remotePort == "3389" && ev.Source is EventSource.Network or EventSource.Edr)
            matches.Add(("T1021.001", ev.EventId, "Connexion réseau sur le port RDP 3389"));

        if (remotePort == "445" && ev.Source is EventSource.Network or EventSource.Edr)
            matches.Add(("T1021.002", ev.EventId, "Connexion réseau sur le port SMB 445"));
    }

    private static string? GetProp(SecurityEvent ev, params string[] keys)
    {
        if (ev.Properties is null)
            return null;

        foreach (var key in keys)
        {
            if (ev.Properties.TryGetValue(key, out var val) && !string.IsNullOrWhiteSpace(val))
                return val;
        }
        return null;
    }

    private static bool ContainsAny(string haystack, params string[] needles)
    {
        if (string.IsNullOrWhiteSpace(haystack))
            return false;

        foreach (var needle in needles)
        {
            if (haystack.Contains(needle, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    private bool CheckConfiguredSync()
    {
        try
        {
            var status = _store.GetStatusAsync().GetAwaiter().GetResult();
            return status.Exists && status.AttackTechniqueCount > 0;
        }
        catch
        {
            return false;
        }
    }

    private string ResolveProviderNameSync()
    {
        try
        {
            var source = _store.GetDataSourceAsync(MitreAttackStixImporter.SourceKey).GetAwaiter().GetResult();
            return source is not null && !string.IsNullOrWhiteSpace(source.Version)
                ? $"MITRE ATT&CK Enterprise {source.Version} (SQLite)"
                : "SQLite MITRE ATT&CK Enterprise";
        }
        catch
        {
            return "SQLite MITRE ATT&CK Enterprise";
        }
    }
}
