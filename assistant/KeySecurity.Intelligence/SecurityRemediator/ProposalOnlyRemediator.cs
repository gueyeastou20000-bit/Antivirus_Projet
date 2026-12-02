using KeySecurity.Intelligence.Core.Abstractions;
using KeySecurity.Intelligence.Core.Models;

namespace KeySecurity.Intelligence.SecurityRemediator;

/// <summary>
/// Planificateur de remédiation strictement limité à la formulation de propositions.
/// M4 ne modifie jamais le système : M1 reste l'unique autorité de politique, de consentement et d'exécution.
/// </summary>
public sealed class ProposalOnlyRemediator : IRemediationPlanner
{
    public Task<IReadOnlyList<RemediationProposal>> CreateProposalsAsync(
        SecurityIncident incident,
        InvestigationReport report,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(incident);
        ArgumentNullException.ThrowIfNull(report);
        cancellationToken.ThrowIfCancellationRequested();

        var proposals = new List<RemediationProposal>();
        var now = DateTimeOffset.UtcNow;
        var entries = report.Timeline?.Entries ?? Array.Empty<TimelineEntry>();
        var hasContradictions = report.ContradictoryIndicators.Count > 0;
        var hasFileContradiction = report.ContradictoryIndicators
            .Any(c => c.Contains("SHA-256", StringComparison.OrdinalIgnoreCase));

        // 1. Si la confiance est faible, si des contradictions existent ou si aucun événement n'est présent :
        // privilégier une demande d'analyse complémentaire avant toute action intrusive.
        if (report.Confidence == ConfidenceLevel.Low || hasContradictions || entries.Count == 0)
        {
            var priority = incident.Severity >= AlertSeverity.High
                ? ProposalPriority.High
                : ProposalPriority.Medium;

            proposals.Add(new RemediationProposal(
                ProposalId: Guid.NewGuid(),
                CreatedAt: now,
                IncidentId: incident.IncidentId,
                ActionType: RemediationActionType.RequestFurtherAnalysis,
                Risk: ProposalRisk.Low,
                Target: $"Incident:{incident.IncidentId}",
                Rationale: hasContradictions
                    ? $"Des indices contradictoires ({report.ContradictoryIndicators.Count}) exigent une vérification préalable avant toute action invasive."
                    : $"Niveau de confiance {report.Confidence} insuffisant pour recommander une action destructive ou intrusive directe.",
                Preconditions:
                [
                    "M1 doit valider le périmètre de collecte complémentaire.",
                    "Aucune modification système n'est exécutée par M4."
                ],
                RequiresUserApproval: true)
            {
                Priority = priority,
                IsReversible = true,
                ReversibilityDetails = "Action purement analytique (lecture seule), sans modification de l'état système.",
                SideEffectsAndRisks =
                [
                    "Délai supplémentaire avant confinement si l'incident s'avère actif."
                ],
                ValidationChecklist =
                [
                    "Confirmer les événements manquants ou ambigus auprès d'EDR/NGAV/Sandbox.",
                    "Obtenir la validation M1 avant déclenchement d'une collecte additionnelle."
                ],
                SourceEvidenceIds = report.Evidence.Select(e => e.EvidenceId).Take(10).ToArray(),
                RequiresM1PolicyApproval = true
            });
        }

        // 2. Quarantaine de fichier (réversible) si chemin observé, confiance >= Moderate, sévérité >= Medium, sans conflit de hash non résolu.
        if (report.Confidence >= ConfidenceLevel.Moderate &&
            incident.Severity >= AlertSeverity.Medium &&
            !hasFileContradiction)
        {
            var fileTargets = entries
                .Where(e => !string.IsNullOrWhiteSpace(e.FilePath))
                .GroupBy(e => e.FilePath!.Trim().Replace('/', '\\'), StringComparer.OrdinalIgnoreCase);

            foreach (var fileGroup in fileTargets)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var evidenceIds = fileGroup
                    .SelectMany(e => e.RelatedEvidenceIds)
                    .DefaultIfEmpty($"EVT-{fileGroup.First().EventId:N}")
                    .Distinct()
                    .ToArray();

                proposals.Add(new RemediationProposal(
                    ProposalId: Guid.NewGuid(),
                    CreatedAt: now,
                    IncidentId: incident.IncidentId,
                    ActionType: RemediationActionType.RequestQuarantine,
                    Risk: ProposalRisk.Moderate,
                    Target: fileGroup.Key,
                    Rationale: $"Le fichier '{fileGroup.Key}' est directement impliqué dans la chronologie de l'incident (confiance {report.Confidence}, sévérité {incident.Severity}).",
                    Preconditions:
                    [
                        "M1 doit vérifier que le chemin ne correspond pas à un fichier système critique protégé.",
                        "Confirmer l'empreinte SHA-256 observée avant déplacement en quarantaine.",
                        "M1 conserve le contrôle exclusif de l'exécution."
                    ],
                    RequiresUserApproval: true)
                {
                    Priority = incident.Severity >= AlertSeverity.High ? ProposalPriority.High : ProposalPriority.Medium,
                    IsReversible = true,
                    ReversibilityDetails = "Réversible : la quarantaine réalisée par M1/M2 doit préserver le fichier isolé pour restauration éventuelle.",
                    SideEffectsAndRisks =
                    [
                        "Indisponibilité de l'application ou du composant si le fichier s'avère légitime (faux positif).",
                        "Risque de dysfonctionnement si le fichier est utilisé par un service système."
                    ],
                    ValidationChecklist =
                    [
                        "Vérifier le verdict NGAV/KDI ou la signature numérique du fichier.",
                        "Confirmer l'autorisation utilisateur et la politique M1 avant quarantaine."
                    ],
                    SourceEvidenceIds = evidenceIds,
                    RequiresM1PolicyApproval = true
                });
            }
        }

        // 3. Terminaison de processus (IRRÉVERSIBLE) uniquement si confiance >= Moderate, sévérité >= High,
        //    avec identité complète obligatoire : HostId, ProcessId > 0, ProcessName et ProcessStartTime.
        //    Deux instances ayant réutilisé le même PID avec un ProcessStartTime ou un nom différent
        //    ne sont jamais fusionnées.
        if (report.Confidence >= ConfidenceLevel.Moderate &&
            incident.Severity >= AlertSeverity.High)
        {
            // Exclure toute instance (HostId, PID, ProcessStartTime) présentant des noms contradictoires au même StartTime.
            var conflictingStartTimeKeys = entries
                .Where(e =>
                    !string.IsNullOrWhiteSpace(e.HostId) &&
                    e.ProcessId is > 0 &&
                    !string.IsNullOrWhiteSpace(e.ProcessName) &&
                    e.ProcessStartTime.HasValue)
                .GroupBy(e => (
                    HostId: e.HostId.Trim().ToUpperInvariant(),
                    Pid: e.ProcessId!.Value,
                    StartTime: e.ProcessStartTime!.Value.ToUniversalTime()))
                .Where(g => g.Select(x => x.ProcessName!.Trim().ToUpperInvariant()).Distinct().Count() > 1)
                .Select(g => g.Key)
                .ToHashSet();

            var processTargets = entries
                .Where(e =>
                    !string.IsNullOrWhiteSpace(e.HostId) &&
                    e.ProcessId is > 0 &&
                    !string.IsNullOrWhiteSpace(e.ProcessName) &&
                    e.ProcessStartTime.HasValue)
                .Where(e => !conflictingStartTimeKeys.Contains((
                    e.HostId.Trim().ToUpperInvariant(),
                    e.ProcessId!.Value,
                    e.ProcessStartTime!.Value.ToUniversalTime())))
                .GroupBy(e => (
                    HostId: e.HostId.Trim().ToUpperInvariant(),
                    Pid: e.ProcessId!.Value,
                    NameKey: e.ProcessName!.Trim().ToUpperInvariant(),
                    StartTime: e.ProcessStartTime!.Value.ToUniversalTime()));

            foreach (var procGroup in processTargets)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var displayName = procGroup.First().ProcessName!.Trim();
                var startTimeIso = procGroup.Key.StartTime.ToString("O");
                var target = $"{procGroup.Key.HostId}:{displayName} (PID={procGroup.Key.Pid}, ProcessStartTime={startTimeIso})";

                proposals.Add(new RemediationProposal(
                    ProposalId: Guid.NewGuid(),
                    CreatedAt: now,
                    IncidentId: incident.IncidentId,
                    ActionType: RemediationActionType.RequestProcessTermination,
                    Risk: ProposalRisk.High,
                    Target: target,
                    Rationale: $"L'instance de processus '{displayName}' (PID {procGroup.Key.Pid}, démarrée à {startTimeIso}) sur '{procGroup.Key.HostId}' participe à un incident de sévérité {incident.Severity} avec confiance {report.Confidence}.",
                    Preconditions:
                    [
                        $"Vérifier impérativement la correspondance exacte du ProcessStartTime ({startTimeIso}) pour éviter toute erreur liée à la réutilisation de PID.",
                        "Validation explicite de l'utilisateur et autorisation M1 obligatoires.",
                        "Ne pas terminer de processus système critique sans confirmation administrateur."
                    ],
                    RequiresUserApproval: true)
                {
                    Priority = incident.Severity == AlertSeverity.Critical ? ProposalPriority.Urgent : ProposalPriority.High,
                    IsReversible = false,
                    ReversibilityDetails = "Irréversible : l'arrêt d'un processus interrompt immédiatement l'exécution et entraîne la perte de son état mémoire volatil.",
                    SideEffectsAndRisks =
                    [
                        "Perte de données non enregistrées et arrêt brutal du service ou de l'application ciblée.",
                        "Perte d'artefacts mémoire utiles à l'investigation forensique si effectuée avant capture.",
                        "Instabilité système possible si le processus est critique."
                    ],
                    ValidationChecklist =
                    [
                        $"Confirmer que le PID {procGroup.Key.Pid} correspond toujours au ProcessStartTime {startTimeIso}.",
                        "Évaluer l'impact métier avant approbation utilisateur.",
                        "Enregistrer la décision finale de M1."
                    ],
                    SourceEvidenceIds = procGroup.Select(e => $"EVT-{e.EventId:N}").Distinct().ToArray(),
                    RequiresM1PolicyApproval = true
                });
            }
        }

        // 4. Isolation réseau (réversible via politique M1) si événements réseau + sévérité >= High + confiance >= Moderate.
        if (report.Confidence >= ConfidenceLevel.Moderate &&
            incident.Severity >= AlertSeverity.High &&
            entries.Any(e => e.Source == EventSource.Network))
        {
            var hosts = entries
                .Where(e => e.Source == EventSource.Network)
                .Select(e => e.HostId.Trim().ToUpperInvariant())
                .Distinct();

            foreach (var host in hosts)
            {
                cancellationToken.ThrowIfCancellationRequested();
                proposals.Add(new RemediationProposal(
                    ProposalId: Guid.NewGuid(),
                    CreatedAt: now,
                    IncidentId: incident.IncidentId,
                    ActionType: RemediationActionType.RequestNetworkIsolation,
                    Risk: ProposalRisk.High,
                    Target: host,
                    Rationale: $"Activité réseau suspecte ou corrélée détectée sur l'hôte '{host}' dans un incident de sévérité {incident.Severity}.",
                    Preconditions:
                    [
                        "Validation M1 et approbation utilisateur obligatoires.",
                        "Maintenir le canal d'administration/récupération défini par la politique M1."
                    ],
                    RequiresUserApproval: true)
                {
                    Priority = incident.Severity == AlertSeverity.Critical ? ProposalPriority.Urgent : ProposalPriority.High,
                    IsReversible = true,
                    ReversibilityDetails = "Réversible : la levée d'isolement réseau peut être ordonnée ultérieurement par M1.",
                    SideEffectsAndRisks =
                    [
                        "Coupure de la connectivité réseau de l'hôte (impact opérationnel fort sur les services distants).",
                        "Risque d'interruption des accès d'administration si aucune exception de contrôle n'est prévue."
                    ],
                    ValidationChecklist =
                    [
                        "Confirmer les indicateurs réseau observés (IP/domaine/port).",
                        "Vérifier l'existence d'une procédure de levée d'isolement dans M1."
                    ],
                    SourceEvidenceIds = entries
                        .Where(e => e.Source == EventSource.Network && string.Equals(e.HostId.Trim(), host, StringComparison.OrdinalIgnoreCase))
                        .Select(e => $"EVT-{e.EventId:N}")
                        .Distinct()
                        .ToArray(),
                    RequiresM1PolicyApproval = true
                });
            }
        }

        // 5. Changement de configuration si des événements d'audit système sont présents.
        var auditEntries = entries.Where(e => e.Source == EventSource.SystemAudit).ToArray();
        if (auditEntries.Length > 0)
        {
            var hosts = auditEntries.Select(e => e.HostId.Trim().ToUpperInvariant()).Distinct();
            foreach (var host in hosts)
            {
                cancellationToken.ThrowIfCancellationRequested();
                proposals.Add(new RemediationProposal(
                    ProposalId: Guid.NewGuid(),
                    CreatedAt: now,
                    IncidentId: incident.IncidentId,
                    ActionType: RemediationActionType.RequestConfigurationChange,
                    Risk: ProposalRisk.Moderate,
                    Target: $"SystemConfiguration:{host}",
                    Rationale: $"Des constats d'audit système sur '{host}' recommandent un durcissement de configuration.",
                    Preconditions:
                    [
                        "Sauvegarder la configuration actuelle avant toute modification par M1.",
                        "Validation utilisateur et contrôle de politique M1 requis."
                    ],
                    RequiresUserApproval: true)
                {
                    Priority = incident.Severity >= AlertSeverity.High ? ProposalPriority.High : ProposalPriority.Medium,
                    IsReversible = true,
                    ReversibilityDetails = "Réversible sous réserve qu'un instantané de la configuration initiale soit conservé par M1 avant modification.",
                    SideEffectsAndRisks =
                    [
                        "Compatibilité applicative pouvant être affectée par le durcissement (ex. fermeture de port ou désactivation d'un service)."
                    ],
                    ValidationChecklist =
                    [
                        "Vérifier la valeur observée et la valeur attendue dans le rapport d'audit.",
                        "Tester la non-régression des services métier après approbation."
                    ],
                    SourceEvidenceIds = auditEntries.Select(e => $"EVT-{e.EventId:N}").Distinct().ToArray(),
                    RequiresM1PolicyApproval = true
                });
            }
        }

        // Si aucune proposition spécifique n'a été générée malgré confiance >= Moderate, proposer une analyse ciblée.
        if (proposals.Count == 0)
        {
            proposals.Add(new RemediationProposal(
                ProposalId: Guid.NewGuid(),
                CreatedAt: now,
                IncidentId: incident.IncidentId,
                ActionType: RemediationActionType.RequestFurtherAnalysis,
                Risk: ProposalRisk.Low,
                Target: incident.IncidentId.ToString(),
                Rationale: $"Validation analytique complémentaire recommandée (confiance {report.Confidence}, sévérité {incident.Severity}).",
                Preconditions:
                [
                    "M1 doit valider la demande selon sa politique.",
                    "Aucune action n'est exécutée par M4."
                ],
                RequiresUserApproval: true)
            {
                Priority = ProposalPriority.Low,
                IsReversible = true,
                ReversibilityDetails = "Action purement analytique (lecture seule).",
                SideEffectsAndRisks = ["Aucun impact système direct."],
                ValidationChecklist = ["Confirmer s'il convient de clôturer ou d'escalader l'incident."],
                SourceEvidenceIds = report.Evidence.Select(e => e.EvidenceId).Take(5).ToArray(),
                RequiresM1PolicyApproval = true
            });
        }

        IReadOnlyList<RemediationProposal> ordered = proposals
            .OrderByDescending(p => p.Priority)
            .ThenBy(p => p.ActionType)
            .ToArray();

        return Task.FromResult(ordered);
    }
}
