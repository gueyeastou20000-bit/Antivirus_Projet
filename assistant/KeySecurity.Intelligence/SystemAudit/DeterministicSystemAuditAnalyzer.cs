using KeySecurity.Intelligence.Core.Abstractions;
using KeySecurity.Intelligence.Core.Models;
using KeySecurity.Intelligence.SecurityResearcher.ThreatIntel;

namespace KeySecurity.Intelligence.SystemAudit;

/// <summary>
/// Analyseur déterministe d'audit système (ports, services, configurations, permissions, logiciels, paramètres).
/// N'exécute aucune modification système et ne prétend jamais avoir inspecté une catégorie non collectée.
/// </summary>
public sealed class DeterministicSystemAuditAnalyzer : ISystemAuditAnalyzer
{
    private static readonly IReadOnlyDictionary<int, (string ServiceLabel, AlertSeverity Severity)> SensitivePorts =
        new Dictionary<int, (string, AlertSeverity)>
        {
            [21] = ("FTP (non chiffré)", AlertSeverity.High),
            [23] = ("Telnet (non chiffré)", AlertSeverity.Critical),
            [135] = ("MS-RPC Endpoint Mapper", AlertSeverity.Medium),
            [139] = ("NetBIOS Session Service", AlertSeverity.Medium),
            [445] = ("SMB", AlertSeverity.High),
            [3389] = ("RDP", AlertSeverity.High),
            [5985] = ("WinRM HTTP", AlertSeverity.Medium),
            [5986] = ("WinRM HTTPS", AlertSeverity.Low)
        };

    private static readonly string[] HighPrivilegeAccounts =
        ["LOCALSYSTEM", "NT AUTHORITY\\SYSTEM", "SYSTEM"];

    private static readonly string[] BroadPrincipals =
        ["EVERYONE", "TOUT LE MONDE", "USERS", "UTILISATEURS", "AUTHENTICATED USERS", "UTILISATEURS AUTHENTIFIÉS"];

    private static readonly string[] RiskyBinaryPathMarkers =
        ["\\TEMP\\", "\\TMP\\", "\\APPDATA\\", "\\DOWNLOADS\\", "\\PUBLIC\\"];

    private readonly ICveLookup _cveLookup;

    public DeterministicSystemAuditAnalyzer(ICveLookup? cveLookup = null)
    {
        _cveLookup = cveLookup ?? new UnavailableCveLookup();
    }

    public async Task<SystemAuditReport> AnalyzeAsync(
        SystemAuditSnapshot snapshot,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        if (string.IsNullOrWhiteSpace(snapshot.HostId))
            throw new ArgumentException("L'identifiant d'hôte de l'instantané est requis.", nameof(snapshot));

        cancellationToken.ThrowIfCancellationRequested();

        var findings = new List<SystemAuditFinding>();
        var gaps = new List<string>();
        var effectiveCoverage = new List<AuditCategoryCoverage>();

        foreach (var category in Enum.GetValues<SystemAuditCategory>())
        {
            cancellationToken.ThrowIfCancellationRequested();
            var coverage = ResolveEffectiveCoverage(snapshot, category);
            effectiveCoverage.Add(coverage);

            if (coverage.State is AuditCollectionState.NotCollected or AuditCollectionState.CollectionFailed)
            {
                gaps.Add(
                    $"Catégorie {category} non inspectée ({coverage.State}) : {coverage.Notes ?? "données absentes de l'instantané."}");
                continue;
            }

            if (coverage.State == AuditCollectionState.PartiallyCollected)
            {
                gaps.Add(
                    $"Catégorie {category} partiellement collectée : {coverage.Notes ?? "couverture incomplète."}");
            }

            switch (category)
            {
                case SystemAuditCategory.OpenPorts:
                    AnalyzeOpenPorts(snapshot.OpenPorts!, findings, cancellationToken);
                    break;
                case SystemAuditCategory.ActiveServices:
                    AnalyzeActiveServices(snapshot.ActiveServices!, findings, cancellationToken);
                    break;
                case SystemAuditCategory.DangerousConfigurations:
                    AnalyzeConfigurations(snapshot.Configurations!, findings, cancellationToken);
                    break;
                case SystemAuditCategory.Permissions:
                    AnalyzePermissions(snapshot.Permissions!, findings, cancellationToken);
                    break;
                case SystemAuditCategory.VulnerableSoftware:
                    await AnalyzeSoftwareAsync(snapshot.InstalledSoftware!, findings, gaps, cancellationToken);
                    break;
                case SystemAuditCategory.SecuritySettings:
                    AnalyzeSecuritySettings(snapshot.SecuritySettings!, findings, cancellationToken);
                    break;
            }
        }

        return new SystemAuditReport(
            ReportId: Guid.NewGuid(),
            HostId: snapshot.HostId.Trim().ToUpperInvariant(),
            AnalyzedAt: DateTimeOffset.UtcNow,
            SnapshotCollectedAt: snapshot.CollectedAt,
            CategoryCoverage: effectiveCoverage,
            Findings: findings,
            UncertaintiesAndGaps: gaps.Distinct().ToArray());
    }

    private static AuditCategoryCoverage ResolveEffectiveCoverage(
        SystemAuditSnapshot snapshot,
        SystemAuditCategory category)
    {
        var hasData = category switch
        {
            SystemAuditCategory.OpenPorts => snapshot.OpenPorts is not null,
            SystemAuditCategory.ActiveServices => snapshot.ActiveServices is not null,
            SystemAuditCategory.DangerousConfigurations => snapshot.Configurations is not null,
            SystemAuditCategory.Permissions => snapshot.Permissions is not null,
            SystemAuditCategory.VulnerableSoftware => snapshot.InstalledSoftware is not null,
            SystemAuditCategory.SecuritySettings => snapshot.SecuritySettings is not null,
            _ => false
        };

        if (snapshot.Coverage.TryGetValue(category, out var declared))
        {
            if (declared.State is AuditCollectionState.Collected or AuditCollectionState.PartiallyCollected && !hasData)
            {
                return declared with
                {
                    State = AuditCollectionState.NotCollected,
                    Notes = "Couverture déclarée collectée mais aucune donnée fournie dans l'instantané."
                };
            }

            return declared;
        }

        return hasData
            ? new AuditCategoryCoverage(category, AuditCollectionState.Collected, "ProvidedSnapshot")
            : new AuditCategoryCoverage(category, AuditCollectionState.NotCollected, null, "Catégorie absente de l'instantané.");
    }

    private static void AnalyzeOpenPorts(
        IReadOnlyList<OpenPortObservation> ports,
        List<SystemAuditFinding> findings,
        CancellationToken cancellationToken)
    {
        foreach (var port in ports)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!port.IsListening)
                continue;

            var isNonLoopback = !IsLoopbackAddress(port.LocalAddress);
            if (!isNonLoopback && !port.IsPubliclyExposed)
                continue;

            if (SensitivePorts.TryGetValue(port.Port, out var rule))
            {
                findings.Add(new SystemAuditFinding(
                    FindingId: $"AUDIT-PORT-{port.Port}-{port.Protocol.ToUpperInvariant()}",
                    Category: SystemAuditCategory.OpenPorts,
                    Severity: port.IsPubliclyExposed ? rule.Severity : AlertSeverity.Medium,
                    Confidence: ConfidenceLevel.High,
                    RuleId: "AUDIT-RULE-PORT-001",
                    Title: $"Port sensible exposé en écoute : {port.Protocol.ToUpperInvariant()}/{port.Port} ({rule.ServiceLabel})",
                    Explanation: $"Le port {port.Port}/{port.Protocol} est en écoute sur '{port.LocalAddress}' (processus '{port.ProcessName ?? "inconnu"}', PID={port.ProcessId?.ToString() ?? "?"}).",
                    ObservedValue: $"{port.Protocol}:{port.LocalAddress}:{port.Port}",
                    ExpectedValue: "Port fermé ou restreint à l'interface locale / filtré par politique réseau",
                    EvidenceReference: $"Port={port.Port}, Address={port.LocalAddress}, PID={port.ProcessId}",
                    RecommendedAction: "Proposer à M1 de vérifier la légitimité du service et de restreindre l'exposition réseau."));
            }
            else if (port.IsPubliclyExposed && string.IsNullOrWhiteSpace(port.ProcessName))
            {
                findings.Add(new SystemAuditFinding(
                    FindingId: $"AUDIT-PORT-UNKNOWN-{port.Port}",
                    Category: SystemAuditCategory.OpenPorts,
                    Severity: AlertSeverity.Medium,
                    Confidence: ConfidenceLevel.Moderate,
                    RuleId: "AUDIT-RULE-PORT-002",
                    Title: $"Port exposé sans processus identifié : {port.Protocol.ToUpperInvariant()}/{port.Port}",
                    Explanation: $"Un port en écoute exposée ({port.LocalAddress}:{port.Port}) ne fournit pas de nom de processus associé.",
                    ObservedValue: $"{port.LocalAddress}:{port.Port} (Process=Unknown)",
                    ExpectedValue: "Processus propriétaire identifié et autorisé",
                    EvidenceReference: $"Port={port.Port}, Address={port.LocalAddress}",
                    RecommendedAction: "Demander à M1 une inspection complémentaire du processus propriétaire."));
            }
        }
    }

    private static void AnalyzeActiveServices(
        IReadOnlyList<ActiveServiceObservation> services,
        List<SystemAuditFinding> findings,
        CancellationToken cancellationToken)
    {
        foreach (var service in services)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!string.Equals(service.Status, "Running", StringComparison.OrdinalIgnoreCase))
                continue;

            var accountUpper = service.ServiceAccount?.Trim().ToUpperInvariant() ?? string.Empty;
            var isHighPrivilege = HighPrivilegeAccounts.Contains(accountUpper);
            var normalizedPath = service.BinaryPath?.Trim().Replace('/', '\\') ?? string.Empty;

            if (IsUnquotedPathWithSpaces(normalizedPath))
            {
                findings.Add(new SystemAuditFinding(
                    FindingId: $"AUDIT-SVC-UNQUOTED-{service.ServiceName}",
                    Category: SystemAuditCategory.ActiveServices,
                    Severity: isHighPrivilege ? AlertSeverity.High : AlertSeverity.Medium,
                    Confidence: ConfidenceLevel.High,
                    RuleId: "AUDIT-RULE-SVC-001",
                    Title: $"Chemin binaire non guillemeté avec espaces sur le service '{service.ServiceName}'",
                    Explanation: $"Le service actif '{service.DisplayName}' s'exécute avec un chemin contenant des espaces non entouré de guillemets (compte '{service.ServiceAccount ?? "inconnu"}').",
                    ObservedValue: normalizedPath,
                    ExpectedValue: "Chemin exécutable entouré de guillemets",
                    EvidenceReference: $"Service={service.ServiceName}, BinaryPath={normalizedPath}",
                    RecommendedAction: "Proposer à M1 une correction de la définition du chemin du service."));
            }

            if (RiskyBinaryPathMarkers.Any(marker => normalizedPath.Contains(marker, StringComparison.OrdinalIgnoreCase)))
            {
                findings.Add(new SystemAuditFinding(
                    FindingId: $"AUDIT-SVC-USERPATH-{service.ServiceName}",
                    Category: SystemAuditCategory.ActiveServices,
                    Severity: isHighPrivilege ? AlertSeverity.Critical : AlertSeverity.High,
                    Confidence: ConfidenceLevel.High,
                    RuleId: "AUDIT-RULE-SVC-002",
                    Title: $"Service actif exécuté depuis un répertoire utilisateur/temporaire : '{service.ServiceName}'",
                    Explanation: $"Le service '{service.ServiceName}' pointe vers un binaire situé dans un emplacement potentiellement modifiable par un utilisateur ({normalizedPath}).",
                    ObservedValue: normalizedPath,
                    ExpectedValue: "Binaire installé dans un répertoire système protégé",
                    EvidenceReference: $"Service={service.ServiceName}, Account={service.ServiceAccount ?? "?"}",
                    RecommendedAction: "Proposer à M1 l'audit du binaire par NGAV et la revue de légitimité du service."));
            }

            if (service.IsSigned == false && isHighPrivilege)
            {
                findings.Add(new SystemAuditFinding(
                    FindingId: $"AUDIT-SVC-UNSIGNED-{service.ServiceName}",
                    Category: SystemAuditCategory.ActiveServices,
                    Severity: AlertSeverity.High,
                    Confidence: ConfidenceLevel.High,
                    RuleId: "AUDIT-RULE-SVC-003",
                    Title: $"Service privilégié non signé : '{service.ServiceName}'",
                    Explanation: $"Le service actif '{service.ServiceName}' s'exécute sous '{service.ServiceAccount}' sans signature numérique valide.",
                    ObservedValue: $"Signed=false, Account={service.ServiceAccount}",
                    ExpectedValue: "Binaire signé par un éditeur de confiance",
                    EvidenceReference: $"Service={service.ServiceName}, BinaryPath={normalizedPath}",
                    RecommendedAction: "Soumettre le binaire à NGAV/KDI et demander validation M1."));
            }
        }
    }

    private static void AnalyzeConfigurations(
        IReadOnlyList<ConfigurationObservation> configurations,
        List<SystemAuditFinding> findings,
        CancellationToken cancellationToken)
    {
        foreach (var cfg in configurations)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (string.Equals(cfg.ObservedValue.Trim(), cfg.ExpectedSafeValue.Trim(), StringComparison.OrdinalIgnoreCase))
                continue;

            findings.Add(new SystemAuditFinding(
                FindingId: $"AUDIT-CFG-{cfg.Component}-{cfg.SettingKey}",
                Category: SystemAuditCategory.DangerousConfigurations,
                Severity: AlertSeverity.High,
                Confidence: ConfidenceLevel.High,
                RuleId: "AUDIT-RULE-CFG-001",
                Title: $"Configuration risquée détectée : {cfg.Component}.{cfg.SettingKey}",
                Explanation: cfg.Description ??
                             $"La configuration observée '{cfg.ObservedValue}' diverge de la valeur sûre attendue '{cfg.ExpectedSafeValue}'.",
                ObservedValue: cfg.ObservedValue,
                ExpectedValue: cfg.ExpectedSafeValue,
                EvidenceReference: $"{cfg.Component}.{cfg.SettingKey}={cfg.ObservedValue}",
                RecommendedAction: "Proposer à M1 un changement de configuration réversible après sauvegarde."));
        }
    }

    private static void AnalyzePermissions(
        IReadOnlyList<PermissionObservation> permissions,
        List<SystemAuditFinding> findings,
        CancellationToken cancellationToken)
    {
        foreach (var perm in permissions)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var principalUpper = perm.Principal.Trim().ToUpperInvariant();
            var rightsUpper = perm.AccessRights.Trim().ToUpperInvariant();
            var hasBroadWrite = BroadPrincipals.Contains(principalUpper) &&
                                (rightsUpper.Contains("WRITE") ||
                                 rightsUpper.Contains("FULL") ||
                                 rightsUpper.Contains("MODIFY"));

            if (!perm.IsOverlyPermissive && !hasBroadWrite)
                continue;

            findings.Add(new SystemAuditFinding(
                FindingId: $"AUDIT-PERM-{Math.Abs(StringComparer.OrdinalIgnoreCase.GetHashCode(perm.ResourcePath + perm.Principal))}",
                Category: SystemAuditCategory.Permissions,
                Severity: hasBroadWrite ? AlertSeverity.High : AlertSeverity.Medium,
                Confidence: ConfidenceLevel.High,
                RuleId: "AUDIT-RULE-PERM-001",
                Title: $"Permission excessive sur '{perm.ResourcePath}'",
                Explanation: $"Le principal '{perm.Principal}' dispose des droits '{perm.AccessRights}' sur la ressource ({perm.ResourceType}).",
                ObservedValue: $"{perm.Principal}:{perm.AccessRights}",
                ExpectedValue: "Principe du moindre privilège (accès en écriture réservé aux comptes autorisés)",
                EvidenceReference: $"Resource={perm.ResourcePath}, Principal={perm.Principal}, Rights={perm.AccessRights}",
                RecommendedAction: "Proposer à M1 un durcissement des ACL après validation utilisateur."));
        }
    }

    private async Task AnalyzeSoftwareAsync(
        IReadOnlyList<InstalledSoftwareObservation> softwareList,
        List<SystemAuditFinding> findings,
        List<string> gaps,
        CancellationToken cancellationToken)
    {
        if (softwareList.Count == 0)
            return;

        if (!_cveLookup.IsConfigured && softwareList.All(s => s.KnownCveIds is null or { Count: 0 }))
        {
            gaps.Add(
                "Logiciels inventoriés sans base CVE configurée : aucune vulnérabilité CVE n'a été déduite ni inventée.");
            return;
        }

        foreach (var software in softwareList)
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (software.KnownCveIds is { Count: > 0 })
            {
                findings.Add(new SystemAuditFinding(
                    FindingId: $"AUDIT-SW-CVE-{software.Name}-{software.Version}",
                    Category: SystemAuditCategory.VulnerableSoftware,
                    Severity: AlertSeverity.High,
                    Confidence: ConfidenceLevel.High,
                    RuleId: "AUDIT-RULE-SW-001",
                    Title: $"Logiciel associé à des CVE connues : {software.Name} {software.Version}",
                    Explanation: $"L'inventaire collecté associe {software.KnownCveIds.Count} CVE ({string.Join(", ", software.KnownCveIds)}) à '{software.Name} {software.Version}'.",
                    ObservedValue: $"{software.Name} {software.Version} ({string.Join(", ", software.KnownCveIds)})",
                    ExpectedValue: "Version corrigée ou mesure d'atténuation validée",
                    EvidenceReference: $"Software={software.Name}, Version={software.Version}",
                    RecommendedAction: "Proposer à M1 la planification d'une mise à jour ou mesure compensatoire."));
            }

            if (_cveLookup.IsConfigured)
            {
                var lookup = await _cveLookup.LookupAsync(
                    new CveLookupQuery(software.Name, software.Version, software.Publisher),
                    cancellationToken);

                if (!lookup.IsAvailable && !string.IsNullOrWhiteSpace(lookup.LimitationNote))
                {
                    gaps.Add(lookup.LimitationNote);
                    continue;
                }

                foreach (var match in lookup.Matches)
                {
                    findings.Add(new SystemAuditFinding(
                        FindingId: $"AUDIT-SW-{match.CveId}-{software.Name}",
                        Category: SystemAuditCategory.VulnerableSoftware,
                        Severity: ParseSeverity(match.Severity),
                        Confidence: ConfidenceLevel.High,
                        RuleId: "AUDIT-RULE-SW-002",
                        Title: $"Vulnérabilité {match.CveId} identifiée sur {software.Name} {software.Version}",
                        Explanation: $"{match.Summary} (Source : {match.SourceProvider}).",
                        ObservedValue: $"{software.Name} {software.Version}",
                        ExpectedValue: "Version corrigée sans CVE critique/élevée",
                        EvidenceReference: $"CVE={match.CveId}, Provider={match.SourceProvider}",
                        RecommendedAction: "Proposer à M1 la mise à jour du logiciel concerné."));
                }
            }
        }
    }

    private static void AnalyzeSecuritySettings(
        IReadOnlyList<SecuritySettingObservation> settings,
        List<SystemAuditFinding> findings,
        CancellationToken cancellationToken)
    {
        foreach (var setting in settings)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (setting.IsCompliant)
                continue;

            findings.Add(new SystemAuditFinding(
                FindingId: $"AUDIT-SEC-{setting.Category}-{setting.SettingName}",
                Category: SystemAuditCategory.SecuritySettings,
                Severity: AlertSeverity.High,
                Confidence: ConfidenceLevel.High,
                RuleId: "AUDIT-RULE-SEC-001",
                Title: $"Paramètre de sécurité non conforme : {setting.SettingName}",
                Explanation: $"Le paramètre '{setting.SettingName}' ({setting.Category}) vaut '{setting.CurrentValue}' au lieu de '{setting.RecommendedValue}'.",
                ObservedValue: setting.CurrentValue,
                ExpectedValue: setting.RecommendedValue,
                EvidenceReference: $"Setting={setting.SettingName}, Current={setting.CurrentValue}",
                RecommendedAction: "Proposer à M1 l'activation ou la mise en conformité du paramètre après approbation."));
        }
    }

    private static bool IsLoopbackAddress(string address)
    {
        var trimmed = address.Trim();
        return trimmed is "127.0.0.1" or "::1" or "localhost";
    }

    private static bool IsUnquotedPathWithSpaces(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || path.StartsWith('"'))
            return false;

        var exeIndex = path.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        var executablePart = exeIndex >= 0 ? path[..(exeIndex + 4)] : path;
        return executablePart.Contains(' ');
    }

    private static AlertSeverity ParseSeverity(string? severity) =>
        severity?.Trim().ToUpperInvariant() switch
        {
            "CRITICAL" => AlertSeverity.Critical,
            "HIGH" => AlertSeverity.High,
            "MEDIUM" or "MODERATE" => AlertSeverity.Medium,
            "LOW" => AlertSeverity.Low,
            _ => AlertSeverity.Medium
        };
}
