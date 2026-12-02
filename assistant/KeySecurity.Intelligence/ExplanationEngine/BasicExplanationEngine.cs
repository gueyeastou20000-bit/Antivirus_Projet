using KeySecurity.Intelligence.Core.Abstractions;
using KeySecurity.Intelligence.Core.Models;

namespace KeySecurity.Intelligence.ExplanationEngine;

/// <summary>
/// Moteur d'explication et de traçabilité déterministe.
/// Distingue explicitement faits observés, hypothèses analytiques, incertitudes et décision finale de M1.
/// </summary>
public sealed class BasicExplanationEngine : ITraceableExplanationEngine
{
    public const string DeterministicEngineDescription =
        "Moteur d'analyse déterministe basé sur des règles vérifiables (non autonome ; aucune décision autonome d'IA générative).";

    public string ExplainAlert(SecurityAlert alert)
    {
        ArgumentNullException.ThrowIfNull(alert);

        return $"[Analyse déterministe] {alert.Title}. Sévérité : {alert.Severity}. Confiance : {alert.Confidence}. " +
               $"Événements sources : {alert.RelatedEventIds.Count}. Preuves : {alert.Evidence.Count}. {alert.Description}";
    }

    public string ExplainProposal(RemediationProposal proposal)
    {
        ArgumentNullException.ThrowIfNull(proposal);

        var reversibility = proposal.IsReversible ? "Réversible" : "Irréversible";
        var approvalText = proposal.RequiresUserApproval
            ? "Validation utilisateur et arbitrage M1 obligatoires avant toute exécution."
            : "Arbitrage et politique d'exécution sous contrôle exclusif de M1.";

        return $"[Proposition M4 - Sans exécution locale] {proposal.ActionType} (Priorité : {proposal.Priority}, " +
               $"Risque : {proposal.Risk}, {reversibility}) sur '{proposal.Target}'. " +
               $"Motif : {proposal.Rationale} {approvalText}";
    }

    public DecisionExplanation ExplainInvestigation(
        InvestigationReport report,
        M1PolicyDecision? m1Decision = null)
    {
        ArgumentNullException.ThrowIfNull(report);

        var sourceEventIds = report.Timeline?.Entries
            .Select(e => e.EventId)
            .Distinct()
            .ToArray() ?? Array.Empty<Guid>();

        var observedFacts = report.ObservedFacts.Count > 0
            ? report.ObservedFacts.Select(f => $"[Fait observé] {f.Description}").ToArray()
            : report.Findings.Select(f => $"[Fait observé] {f}").ToArray();

        var hypotheses = report.Hypotheses
            .Select(h => $"[Hypothèse non confirmée - Confiance {h.Confidence}] {h.Statement} (Critère de vérification : {h.VerificationCriteria})")
            .ToArray();

        var reasoningSteps = new List<string>
        {
            $"1. Collecte et déduplication des événements de l'incident {report.IncidentId} ({sourceEventIds.Length} événement(s) retenu(s)).",
            $"2. Application des règles de corrélation déterministes : {(report.CorrelationRulesApplied.Count > 0 ? string.Join(", ", report.CorrelationRulesApplied) : "aucune règle activée")}.",
            $"3. Confrontation des indices : {report.ConcordantIndicators.Count} indice(s) concordant(s), {report.ContradictoryIndicators.Count} indice(s) contradictoire(s).",
            $"4. Enrichissement Threat Intelligence : {report.AttackMappings.Count} technique(s) MITRE ATT&CK, {report.CveReferences.Count} référence(s) CVE.",
            $"5. Évaluation prudente de la confiance : {report.Confidence}.",
            m1Decision is null
                ? "6. Décision finale M1 : en attente ou non encore transmise à M4."
                : $"6. Décision finale M1 enregistrée : {m1Decision.Status} par '{m1Decision.DecidedBy}' le {m1Decision.DecidedAt:O}" +
                  (string.IsNullOrWhiteSpace(m1Decision.Reason) ? "." : $" ({m1Decision.Reason}).")
        };

        var narrative = $"{report.ExecutiveSummary} {report.Assessment} " +
                        (m1Decision is null
                            ? "Décision finale M1 : non disponible."
                            : $"Décision finale M1 : {m1Decision.Status} ({m1Decision.DecidedBy}).");

        return new DecisionExplanation(
            SubjectId: report.IncidentId,
            SubjectType: nameof(InvestigationReport),
            GeneratedAt: DateTimeOffset.UtcNow,
            EngineNature: DeterministicEngineDescription,
            SourceEventIds: sourceEventIds,
            Evidence: report.Evidence,
            CorrelationRulesUsed: report.CorrelationRulesApplied,
            ObservedFacts: observedFacts,
            Hypotheses: hypotheses,
            DeterministicReasoningSteps: reasoningSteps,
            Confidence: report.Confidence,
            Uncertainties: report.Uncertainties,
            Recommendations: report.RecommendedNextSteps,
            M1Decision: m1Decision,
            NarrativeSummary: narrative);
    }

    public DecisionExplanation ExplainProposalDetailed(
        RemediationProposal proposal,
        InvestigationReport? report = null,
        M1PolicyDecision? m1Decision = null)
    {
        ArgumentNullException.ThrowIfNull(proposal);

        var sourceEventIds = report?.Timeline?.Entries
            .Select(e => e.EventId)
            .Distinct()
            .ToArray() ?? Array.Empty<Guid>();

        var matchingEvidence = report?.Evidence
            .Where(e => proposal.SourceEvidenceIds.Count == 0 || proposal.SourceEvidenceIds.Contains(e.EvidenceId))
            .ToArray() ?? Array.Empty<ThreatEvidence>();

        var observedFacts = new List<string>
        {
            $"[Fait observé] Action proposée : {proposal.ActionType} sur cible '{proposal.Target}'.",
            $"[Fait observé] Réversibilité : {(proposal.IsReversible ? "Réversible" : "Irréversible")} — {proposal.ReversibilityDetails}"
        };
        if (report is not null)
        {
            observedFacts.AddRange(report.ObservedFacts.Select(f => $"[Fait observé] {f.Description}"));
        }

        var hypotheses = report?.Hypotheses
            .Select(h => $"[Hypothèse - Confiance {h.Confidence}] {h.Statement}")
            .ToArray() ?? Array.Empty<string>();

        var reasoningSteps = new List<string>
        {
            $"1. Raison de la proposition : {proposal.Rationale}",
            $"2. Évaluation du risque ({proposal.Risk}) et de la priorité ({proposal.Priority}).",
            $"3. Risques/effets secondaires identifiés : {(proposal.SideEffectsAndRisks.Count > 0 ? string.Join(" | ", proposal.SideEffectsAndRisks) : "Non spécifiés")}.",
            $"4. Prérequis avant exécution par M1 : {string.Join(" | ", proposal.Preconditions)}.",
            m1Decision is null
                ? "5. Décision finale M1 : en attente de validation politique et utilisateur."
                : $"5. Décision finale M1 : {m1Decision.Status} par '{m1Decision.DecidedBy}' le {m1Decision.DecidedAt:O}."
        };

        var recommendations = new List<string>();
        recommendations.AddRange(proposal.ValidationChecklist);
        if (recommendations.Count == 0)
            recommendations.AddRange(proposal.Preconditions);

        var uncertainties = report?.Uncertainties ??
            ["Aucun rapport d'investigation complet fourni ; validation préalable requise avant exécution par M1."];

        var confidence = report?.Confidence ?? ConfidenceLevel.Low;

        return new DecisionExplanation(
            SubjectId: proposal.ProposalId,
            SubjectType: nameof(RemediationProposal),
            GeneratedAt: DateTimeOffset.UtcNow,
            EngineNature: DeterministicEngineDescription,
            SourceEventIds: sourceEventIds,
            Evidence: matchingEvidence,
            CorrelationRulesUsed: report?.CorrelationRulesApplied ?? Array.Empty<string>(),
            ObservedFacts: observedFacts,
            Hypotheses: hypotheses,
            DeterministicReasoningSteps: reasoningSteps,
            Confidence: confidence,
            Uncertainties: uncertainties,
            Recommendations: recommendations,
            M1Decision: m1Decision,
            NarrativeSummary: ExplainProposal(proposal));
    }

    public DecisionExplanation ExplainAlertDetailed(
        SecurityAlert alert,
        CorrelationResult? correlationResult = null,
        M1PolicyDecision? m1Decision = null)
    {
        ArgumentNullException.ThrowIfNull(alert);

        var rules = correlationResult?.Groups
            .Where(g => g.EventIds.Any(id => alert.RelatedEventIds.Contains(id)))
            .SelectMany(g => g.Evidence)
            .Select(e => $"{e.Type} ({e.Strength})")
            .Distinct()
            .ToArray() ?? Array.Empty<string>();

        var observedFacts = alert.Evidence
            .Select(e => $"[Fait observé] {e.Category} : {e.Description} (Source={e.SourceEventId})")
            .ToArray();

        var uncertainties = new List<string>();
        if (alert.Evidence.Count == 0)
            uncertainties.Add("Aucune preuve structurée attachée à l'alerte.");
        if (rules.Length == 0)
            uncertainties.Add("Aucune règle de corrélation associée fournie pour cette alerte.");

        var reasoningSteps = new List<string>
        {
            $"1. Alerte '{alert.Title}' de sévérité {alert.Severity} et confiance {alert.Confidence}.",
            $"2. Événements associés : {alert.RelatedEventIds.Count}, preuves : {alert.Evidence.Count}.",
            m1Decision is null
                ? "3. Aucune décision finale M1 attachée."
                : $"3. Décision M1 : {m1Decision.Status} ({m1Decision.DecidedBy})."
        };

        return new DecisionExplanation(
            SubjectId: alert.AlertId,
            SubjectType: nameof(SecurityAlert),
            GeneratedAt: DateTimeOffset.UtcNow,
            EngineNature: DeterministicEngineDescription,
            SourceEventIds: alert.RelatedEventIds,
            Evidence: alert.Evidence,
            CorrelationRulesUsed: rules,
            ObservedFacts: observedFacts,
            Hypotheses: Array.Empty<string>(),
            DeterministicReasoningSteps: reasoningSteps,
            Confidence: alert.Confidence,
            Uncertainties: uncertainties,
            Recommendations: ["Soumettre à investigation Researcher et validation M1 avant toute action."],
            M1Decision: m1Decision,
            NarrativeSummary: ExplainAlert(alert));
    }
}
