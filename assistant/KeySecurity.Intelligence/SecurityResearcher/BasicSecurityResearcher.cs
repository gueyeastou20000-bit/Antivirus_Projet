using KeySecurity.Intelligence.Core.Abstractions;
using KeySecurity.Intelligence.Core.Models;
using KeySecurity.Intelligence.IncidentAnalysis.Reconstruction;
using KeySecurity.Intelligence.SecurityResearcher.EventAnalysis;
using KeySecurity.Intelligence.SecurityResearcher.ThreatIntel;

namespace KeySecurity.Intelligence.SecurityResearcher;

/// <summary>
/// Moteur d'investigation déterministe consolidé.
/// Exploite les corrélations vérifiables, reconstruit la chronologie,
/// identifie les indices concordants/contradictoires et sépare faits observés et hypothèses.
/// </summary>
public sealed class BasicSecurityResearcher : IResearcher
{
    private readonly IEventCorrelator _correlator;
    private readonly IIncidentReconstructor _reconstructor;
    private readonly ICveLookup _cveLookup;
    private readonly IAttackMapper _attackMapper;

    public BasicSecurityResearcher()
        : this(null, null, null, null)
    {
    }

    public BasicSecurityResearcher(
        IEventCorrelator? correlator = null,
        IIncidentReconstructor? reconstructor = null,
        ICveLookup? cveLookup = null,
        IAttackMapper? attackMapper = null)
    {
        _correlator = correlator ?? new HybridEventCorrelator();
        _reconstructor = reconstructor ?? new DeterministicIncidentReconstructor(_correlator);
        _cveLookup = cveLookup ?? new UnavailableCveLookup();
        _attackMapper = attackMapper ?? new UnavailableAttackMapper();
    }

    public async Task<InvestigationReport> InvestigateAsync(
        SecurityIncident incident,
        IReadOnlyCollection<SecurityEvent> events,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(incident);
        ArgumentNullException.ThrowIfNull(events);
        cancellationToken.ThrowIfCancellationRequested();

        var deduplicatedEvents = DeduplicateEvents(events, cancellationToken);
        var correlation = await _correlator.CorrelateAsync(deduplicatedEvents, cancellationToken);
        var timeline = await _reconstructor.ReconstructAsync(incident, deduplicatedEvents, correlation, cancellationToken);

        var eventById = deduplicatedEvents.ToDictionary(e => e.EventId);
        var relevantEvents = timeline.Entries
            .Select(entry => eventById[entry.EventId])
            .ToArray();

        var observedFacts = BuildObservedFacts(relevantEvents, timeline).ToList();
        var concordant = IdentifyConcordantIndicators(incident, relevantEvents, timeline);
        var contradictory = IdentifyContradictoryIndicators(incident, relevantEvents, timeline);
        var hypotheses = BuildHypotheses(relevantEvents, timeline, observedFacts, contradictory);
        var evidence = BuildThreatEvidence(relevantEvents, timeline, contradictory).ToList();

        var attackResult = await _attackMapper.MapAsync(relevantEvents, correlation, cancellationToken);
        foreach (var mapping in attackResult.Mappings)
        {
            observedFacts.Add(new ObservedFact(
                FactId: $"FACT-ATT-{mapping.TechniqueId}",
                Category: "ThreatIntel.MitreAttack",
                Description: $"Correspondance MITRE ATT&CK {mapping.TechniqueId} ({mapping.TechniqueName}, tactique '{mapping.Tactic}') : {mapping.Rationale}",
                SourceEventId: string.Join(",", mapping.RelatedEventIds),
                ObservedValue: mapping.SourceProvider));

            evidence.Add(new ThreatEvidence(
                EvidenceId: $"ATT-{mapping.TechniqueId}",
                Category: "MitreAttack",
                Description: $"{mapping.TechniqueId} - {mapping.TechniqueName} ({mapping.Tactic}) : {mapping.Rationale}",
                SourceEventId: string.Join(",", mapping.RelatedEventIds),
                ObservedValue: mapping.SourceProvider));
        }

        var cveQueries = ExtractSoftwareQueries(relevantEvents);
        var cveMatches = new List<CveAdvisoryReference>();
        string? cveLimitation = null;

        if (!_cveLookup.IsConfigured)
        {
            var probe = await _cveLookup.LookupAsync(
                cveQueries.FirstOrDefault() ?? new CveLookupQuery("Uninspected"),
                cancellationToken);
            cveLimitation = probe.LimitationNote;
        }
        else
        {
            foreach (var query in cveQueries)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var result = await _cveLookup.LookupAsync(query, cancellationToken);
                if (!result.IsAvailable && !string.IsNullOrWhiteSpace(result.LimitationNote))
                    cveLimitation ??= result.LimitationNote;
                cveMatches.AddRange(result.Matches);
            }

            cveMatches = cveMatches
                .DistinctBy(c => c.CveId, StringComparer.OrdinalIgnoreCase)
                .ToList();

            foreach (var cve in cveMatches)
            {
                observedFacts.Add(new ObservedFact(
                    FactId: $"FACT-CVE-{cve.CveId}",
                    Category: "ThreatIntel.Cve",
                    Description: $"Référence CVE {cve.CveId} ({cve.Severity ?? "UNKNOWN"}) pour '{cve.MatchedSoftware ?? "logiciel"}' : {cve.Summary}",
                    SourceEventId: cve.SourceProvider,
                    ObservedValue: cve.CveId));

                evidence.Add(new ThreatEvidence(
                    EvidenceId: $"CVE-{cve.CveId}",
                    Category: "CveAdvisory",
                    Description: $"{cve.CveId} ({cve.Severity ?? "UNKNOWN"}) : {cve.Summary}",
                    SourceEventId: cve.SourceProvider,
                    ObservedValue: cve.MatchedSoftware ?? cve.CveId));
            }
        }

        var limitations = new List<string>();
        if (!attackResult.IsAvailable)
        {
            limitations.Add(attackResult.LimitationNote
                ?? "Référentiel MITRE ATT&CK non configuré : aucune correspondance tactique n'a été générée.");
        }

        if (!string.IsNullOrWhiteSpace(cveLimitation))
            limitations.Add(cveLimitation);
        else if (_cveLookup.IsConfigured && cveQueries.Count == 0)
            limitations.Add("Aucun nom/version de logiciel exploitable dans les événements pour une interrogation CVE.");

        limitations.Add("Analyse purement déterministe basée uniquement sur les événements fournis ; aucune collecte système directe n'est réalisée par M4.");

        var uncertainties = new List<string>();
        uncertainties.AddRange(timeline.GapsAndUncertainties);
        uncertainties.AddRange(contradictory.Select(c => $"Indice contradictoire ou ambigu : {c}"));
        var distinctNonUnknownSources = relevantEvents
            .Select(e => e.Source)
            .Where(s => s != EventSource.Unknown)
            .Distinct()
            .Count();
        if (distinctNonUnknownSources >= 2 && timeline.CorrelationGroups.Count == 0)
        {
            uncertainties.Add(
                "Plusieurs sources distinctes sont présentes mais aucune corrélation technique vérifiable ne les relie.");
        }
        if (!attackResult.IsAvailable || !_cveLookup.IsConfigured)
            uncertainties.Add("Enrichissement externe partiel ou absent (CVE / MITRE ATT&CK).");

        var distinctUncertainties = uncertainties.Distinct().ToArray();
        var confidence = ComputeConfidence(incident, relevantEvents, timeline, concordant, contradictory);

        var findings = timeline.Entries
            .Select(entry =>
                $"[#{entry.Order}] {entry.Timestamp:O} | {entry.Source} | {entry.EventType} | Host={entry.HostId}" +
                (entry.IsDirectlyLinkedToIncident ? string.Empty : " [Corrélé par contexte]") +
                $" : {entry.Summary}")
            .ToArray();

        var rulesApplied = timeline.CorrelationGroups
            .SelectMany(g => g.Evidence)
            .Select(e => $"{e.Type} ({e.Strength})")
            .Distinct()
            .ToArray();

        var recommendedNextSteps = BuildRecommendations(incident, relevantEvents, timeline, contradictory, confidence);

        var executiveSummary = relevantEvents.Length == 0
            ? $"Investigation déterministe de l'incident '{incident.Title}' : aucun événement correspondant disponible."
            : $"Investigation déterministe de l'incident '{incident.Title}' : {relevantEvents.Length} événement(s) analysé(s) sur {relevantEvents.Select(e => e.Source).Distinct().Count()} source(s), confiance {confidence}.";

        var assessment = BuildAssessmentText(relevantEvents, timeline, concordant, contradictory, confidence);

        return new InvestigationReport(
            ReportId: Guid.NewGuid(),
            GeneratedAt: DateTimeOffset.UtcNow,
            IncidentId: incident.IncidentId,
            ExecutiveSummary: executiveSummary,
            Assessment: assessment,
            Confidence: confidence,
            Findings: findings,
            Uncertainties: distinctUncertainties,
            RecommendedNextSteps: recommendedNextSteps,
            Evidence: evidence)
        {
            Timeline = timeline,
            ObservedFacts = observedFacts,
            Hypotheses = hypotheses,
            ConcordantIndicators = concordant,
            ContradictoryIndicators = contradictory,
            CorrelationRulesApplied = rulesApplied,
            AttackMappings = attackResult.Mappings,
            CveReferences = cveMatches,
            Limitations = limitations
        };
    }

    private static IReadOnlyList<SecurityEvent> DeduplicateEvents(
        IReadOnlyCollection<SecurityEvent> events,
        CancellationToken cancellationToken)
    {
        var list = new List<SecurityEvent>(events.Count);
        var seen = new HashSet<Guid>();

        foreach (var ev in events)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (ev is null)
                throw new ArgumentException("La collection d'événements contient un élément null.", nameof(events));

            if (seen.Add(ev.EventId))
                list.Add(ev);
        }

        return list;
    }

    private static IReadOnlyList<ObservedFact> BuildObservedFacts(
        IReadOnlyList<SecurityEvent> events,
        IncidentTimeline timeline)
    {
        var facts = new List<ObservedFact>();

        foreach (var ev in events)
        {
            var observedParts = new List<string>();
            if (!string.IsNullOrWhiteSpace(ev.ProcessName) || ev.ProcessId.HasValue)
                observedParts.Add($"Process={ev.ProcessName ?? "?"} (PID={ev.ProcessId?.ToString() ?? "?"})");
            if (!string.IsNullOrWhiteSpace(ev.FilePath))
                observedParts.Add($"File={ev.FilePath}");
            if (!string.IsNullOrWhiteSpace(ev.Sha256))
                observedParts.Add($"SHA256={ev.Sha256}");

            facts.Add(new ObservedFact(
                FactId: $"FACT-EVT-{ev.EventId:N}",
                Category: $"Telemetry.{ev.Source}",
                Description: $"Événement observé '{ev.EventType}' sur l'hôte '{ev.HostId}' à {ev.Timestamp:O} : {ev.Description}",
                SourceEventId: ev.EventId.ToString(),
                ObservedValue: observedParts.Count > 0 ? string.Join("; ", observedParts) : null));
        }

        foreach (var group in timeline.CorrelationGroups)
        {
            foreach (var ev in group.Evidence)
            {
                facts.Add(new ObservedFact(
                    FactId: $"FACT-CORR-{ev.EvidenceId}",
                    Category: $"Correlation.{ev.Type}",
                    Description: $"Lien déterministe ({ev.Strength}) entre {ev.RelatedEventIds.Count} événement(s) : {ev.Description}",
                    SourceEventId: string.Join(",", ev.RelatedEventIds),
                    ObservedValue: ev.Type.ToString()));
            }
        }

        return facts;
    }

    private static IReadOnlyList<string> IdentifyConcordantIndicators(
        SecurityIncident incident,
        IReadOnlyList<SecurityEvent> events,
        IncidentTimeline timeline)
    {
        var concordant = new List<string>();

        var hasMultiSourceCorroboration = timeline.CorrelationGroups.Any(g =>
        {
            var groupSources = g.EventIds
                .Select(id => events.FirstOrDefault(e => e.EventId == id)?.Source ?? EventSource.Unknown)
                .Where(s => s != EventSource.Unknown)
                .Distinct()
                .Count();
            return groupSources >= 2 &&
                   g.Evidence.Any(e => e.Type is not CorrelationType.TemporalProximity and not CorrelationType.SameHost);
        });

        if (hasMultiSourceCorroboration)
        {
            var distinctSources = events.Select(e => e.Source).Where(s => s != EventSource.Unknown).Distinct().ToArray();
            concordant.Add(
                $"Corroboration multi-sources effective via corrélation technique ({string.Join(", ", distinctSources)}).");
        }

        var strongHashGroups = timeline.CorrelationGroups
            .Where(g => g.Evidence.Any(e => e.Type == CorrelationType.SameFileHash))
            .ToArray();
        if (strongHashGroups.Length > 0)
        {
            concordant.Add(
                $"{strongHashGroups.Length} groupe(s) partagent une empreinte SHA-256 valide identique (preuve forte).");
        }

        var pathGroups = timeline.CorrelationGroups
            .Where(g => g.Evidence.Any(e => e.Type == CorrelationType.SameFilePath))
            .ToArray();
        if (pathGroups.Length > 0)
        {
            concordant.Add(
                $"{pathGroups.Length} groupe(s) référencent le même chemin de fichier normalisé.");
        }

        var processGroups = timeline.CorrelationGroups
            .Where(g => g.Evidence.Any(e => e.Type == CorrelationType.SameProcess))
            .ToArray();
        if (processGroups.Length > 0)
        {
            concordant.Add(
                $"{processGroups.Length} groupe(s) confirment une continuité de processus (hôte, PID, nom et ProcessStartTime cohérents).");
        }

        if (events.Count > 0 && events.All(e => string.Equals(e.HostId.Trim(), events[0].HostId.Trim(), StringComparison.OrdinalIgnoreCase)))
        {
            concordant.Add($"Tous les événements analysés proviennent du même hôte normalisé ('{events[0].HostId.Trim()}').");
        }

        if (incident.AlertIds.Count > 0 && events.Count > 0)
            concordant.Add($"L'incident est rattaché à {incident.AlertIds.Count} alerte(s) enregistrée(s).");

        return concordant;
    }

    private static IReadOnlyList<string> IdentifyContradictoryIndicators(
        SecurityIncident incident,
        IReadOnlyList<SecurityEvent> events,
        IncidentTimeline timeline)
    {
        var contradictory = new List<string>();

        // Même chemin normalisé avec des SHA-256 valides distincts
        var pathHashConflicts = events
            .Where(e => !string.IsNullOrWhiteSpace(e.FilePath) && IsValidSha256(e.Sha256))
            .GroupBy(e => NormalizePath(e.FilePath!), StringComparer.OrdinalIgnoreCase)
            .Where(g => g.Select(e => e.Sha256!.Trim().ToUpperInvariant()).Distinct().Count() > 1);

        foreach (var conflict in pathHashConflicts)
        {
            var hashes = conflict.Select(e => e.Sha256!.Trim().ToUpperInvariant()).Distinct().Count();
            contradictory.Add(
                $"Le chemin '{conflict.Key}' est associé à {hashes} empreintes SHA-256 distinctes (remplacement de fichier possible ou collision de chemin).");
        }

        // Même hôte + PID avec noms ou ProcessStartTime différents (réutilisation possible de PID)
        var pidConflicts = events
            .Where(e => e.ProcessId is > 0 && !string.IsNullOrWhiteSpace(e.HostId))
            .GroupBy(e => (Host: e.HostId.Trim().ToUpperInvariant(), Pid: e.ProcessId!.Value));

        foreach (var group in pidConflicts)
        {
            var names = group
                .Where(e => !string.IsNullOrWhiteSpace(e.ProcessName))
                .Select(e => e.ProcessName!.Trim().ToUpperInvariant())
                .Distinct()
                .ToArray();

            if (names.Length > 1)
            {
                contradictory.Add(
                    $"Le PID {group.Key.Pid} sur l'hôte '{group.Key.Host}' correspond à plusieurs noms de processus ({string.Join(", ", names)}), suggérant une réutilisation de PID.");
            }

            var startTimes = group
                .Where(e => e.ProcessStartTime.HasValue)
                .Select(e => e.ProcessStartTime!.Value)
                .Distinct()
                .ToArray();

            if (startTimes.Length > 1)
            {
                contradictory.Add(
                    $"Le PID {group.Key.Pid} sur l'hôte '{group.Key.Host}' présente {startTimes.Length} ProcessStartTime distincts (instances de processus différentes).");
            }
        }

        // Événements hors fenêtre temporelle déclarée de l'incident
        var outOfWindow = events
            .Where(e => e.Timestamp < incident.FirstSeen || e.Timestamp > incident.LastSeen)
            .ToArray();
        if (outOfWindow.Length > 0)
        {
            contradictory.Add(
                $"{outOfWindow.Length} événement(s) corrélé(s) se situent en dehors de la fenêtre FirstSeen/LastSeen de l'incident.");
        }

        // Sévérité élevée non corroborée
        if (incident.Severity >= AlertSeverity.High &&
            timeline.CorrelationGroups.Count == 0 &&
            events.Count <= 1)
        {
            contradictory.Add(
                $"L'incident a une sévérité {incident.Severity} mais ne s'appuie que sur {events.Count} événement(s) sans corrélation multi-indices.");
        }

        return contradictory;
    }

    private static IReadOnlyList<AnalyticalHypothesis> BuildHypotheses(
        IReadOnlyList<SecurityEvent> events,
        IncidentTimeline timeline,
        IReadOnlyList<ObservedFact> facts,
        IReadOnlyList<string> contradictory)
    {
        var hypotheses = new List<AnalyticalHypothesis>();

        var hashGroups = timeline.CorrelationGroups
            .Where(g => g.Evidence.Any(e => e.Type == CorrelationType.SameFileHash))
            .ToArray();

        if (hashGroups.Length > 0)
        {
            var multiSource = events.Select(e => e.Source).Distinct().Count() >= 2;
            hypotheses.Add(new AnalyticalHypothesis(
                HypothesisId: "HYP-SHARED-ARTIFACT",
                Statement: multiSource
                    ? "Hypothèse : plusieurs modules observent un même binaire ou artefact tout au long de son cycle de vie (sous réserve de confirmation de malveillance)."
                    : "Hypothèse : plusieurs événements d'une même source concernent un binaire identique.",
                Confidence: contradictory.Count == 0 && multiSource ? ConfidenceLevel.High : ConfidenceLevel.Moderate,
                SupportingFactIds: facts.Where(f => f.Category.Contains("SameFileHash")).Select(f => f.FactId).ToArray(),
                VerificationCriteria: "Vérifier le verdict NGAV/Sandbox et la signature numérique du binaire avant toute classification définitive.",
                IsConfirmed: false));
        }

        var processGroups = timeline.CorrelationGroups
            .Where(g => g.Evidence.Any(e => e.Type == CorrelationType.SameProcess))
            .ToArray();

        if (processGroups.Length > 0)
        {
            hypotheses.Add(new AnalyticalHypothesis(
                HypothesisId: "HYP-PROCESS-CHAIN",
                Statement: "Hypothèse : les événements regroupés pourraient refléter une séquence d'actions d'une même instance de processus.",
                Confidence: contradictory.Count == 0 ? ConfidenceLevel.Moderate : ConfidenceLevel.Low,
                SupportingFactIds: facts.Where(f => f.Category.Contains("SameProcess")).Select(f => f.FactId).ToArray(),
                VerificationCriteria: "Confirmer la légitimité du binaire parent/enfant et les arguments de ligne de commande auprès d'EDR/M1.",
                IsConfirmed: false));
        }

        if (hypotheses.Count == 0 && events.Count > 0)
        {
            hypotheses.Add(new AnalyticalHypothesis(
                HypothesisId: "HYP-ISOLATED-SIGNAL",
                Statement: "Hypothèse : les événements disponibles ne montrent pas encore de chaîne corrélée suffisante pour caractériser une attaque.",
                Confidence: ConfidenceLevel.Low,
                SupportingFactIds: facts.Take(3).Select(f => f.FactId).ToArray(),
                VerificationCriteria: "Collecter des événements complémentaires (processus parent, réseau, verdict NGAV/Sandbox) avant décision.",
                IsConfirmed: false));
        }

        return hypotheses;
    }

    private static IReadOnlyList<ThreatEvidence> BuildThreatEvidence(
        IReadOnlyList<SecurityEvent> events,
        IncidentTimeline timeline,
        IReadOnlyList<string> contradictory)
    {
        var evidence = new List<ThreatEvidence>();

        foreach (var ev in events)
        {
            evidence.Add(new ThreatEvidence(
                EvidenceId: $"EVT-{ev.EventId:N}",
                Category: ev.Source.ToString(),
                Description: ev.Description,
                SourceEventId: ev.EventId.ToString(),
                ObservedValue: ev.Sha256 ?? ev.ProcessName ?? ev.FilePath));
        }

        foreach (var group in timeline.CorrelationGroups)
        {
            foreach (var corr in group.Evidence)
            {
                evidence.Add(new ThreatEvidence(
                    EvidenceId: corr.EvidenceId,
                    Category: $"Correlation:{corr.Type}",
                    Description: $"{corr.Description} (Force={corr.Strength})",
                    SourceEventId: string.Join(",", corr.RelatedEventIds),
                    ObservedValue: corr.Strength.ToString()));
            }
        }

        for (var i = 0; i < contradictory.Count; i++)
        {
            evidence.Add(new ThreatEvidence(
                EvidenceId: $"CONTRA-{i + 1}",
                Category: "Contradiction",
                Description: contradictory[i],
                SourceEventId: "Multiple",
                ObservedValue: "ConflictDetected",
                ExpectedValue: "ConsistentTelemetry"));
        }

        return evidence;
    }

    private static ConfidenceLevel ComputeConfidence(
        SecurityIncident incident,
        IReadOnlyList<SecurityEvent> events,
        IncidentTimeline timeline,
        IReadOnlyList<string> concordant,
        IReadOnlyList<string> contradictory)
    {
        if (events.Count == 0)
            return ConfidenceLevel.Low;

        var nonUnknownSources = events
            .Select(e => e.Source)
            .Where(s => s != EventSource.Unknown)
            .Distinct()
            .Count();

        if (nonUnknownSources == 0 || (timeline.MissingIncidentEventIds.Count > 0 && events.Count <= 1))
            return ConfidenceLevel.Low;

        if (contradictory.Count > concordant.Count)
            return ConfidenceLevel.Low;

        var sourceByEventId = events.ToDictionary(e => e.EventId, e => e.Source);

        // La diversité des sources sans relation technique vérifiable ne suffit pas :
        // seules les corrélations fondées sur un artefact ou une identité vérifiable comptent.
        var verifiableGroups = timeline.CorrelationGroups
            .Where(g => g.Evidence.Any(e =>
                e.Type is CorrelationType.SameFileHash
                    or CorrelationType.SameFilePath
                    or CorrelationType.SameProcess
                    or CorrelationType.SharedNetworkIndicator
                    or CorrelationType.ParentChildProcess
                    or CorrelationType.BehavioralSequence))
            .ToArray();

        if (events.Count >= 2 && verifiableGroups.Length == 0)
            return ConfidenceLevel.Low;

        var hasStrongCorrelation = verifiableGroups
            .Any(g => g.Evidence.Any(e => e.Strength == CorrelationStrength.Strong));

        var hasEffectiveMultiSourceCorroboration = verifiableGroups.Any(g =>
            g.EventIds
                .Select(id => sourceByEventId.TryGetValue(id, out var src) ? src : EventSource.Unknown)
                .Where(s => s != EventSource.Unknown)
                .Distinct()
                .Count() >= 2);

        if (events.Count >= 2 &&
            verifiableGroups.Length > 0 &&
            (hasStrongCorrelation || hasEffectiveMultiSourceCorroboration) &&
            concordant.Count >= 2 &&
            contradictory.Count == 0 &&
            timeline.MissingIncidentEventIds.Count == 0)
        {
            return ConfidenceLevel.High;
        }

        return ConfidenceLevel.Moderate;
    }

    private static IReadOnlyList<string> BuildRecommendations(
        SecurityIncident incident,
        IReadOnlyList<SecurityEvent> events,
        IncidentTimeline timeline,
        IReadOnlyList<string> contradictory,
        ConfidenceLevel confidence)
    {
        var recommendations = new List<string>
        {
            "Valider les événements sources et leur provenance avant toute action corrective."
        };

        if (timeline.MissingIncidentEventIds.Count > 0)
        {
            recommendations.Add(
                $"Récupérer les {timeline.MissingIncidentEventIds.Count} événement(s) manquant(s) référencé(s) par l'incident.");
        }

        if (contradictory.Count > 0)
        {
            recommendations.Add(
                "Lever les ambiguïtés détectées (conflits de hash, réutilisation possible de PID ou écart temporel) avant toute remédiation destructive.");
        }

        if (events.Any(e => !string.IsNullOrWhiteSpace(e.FilePath) || IsValidSha256(e.Sha256)) &&
            confidence != ConfidenceLevel.Low)
        {
            recommendations.Add(
                "Soumettre le binaire ou fichier suspect à une vérification NGAV/Sandbox via M1 si ce verdict n'est pas déjà confirmé.");
        }

        recommendations.Add("Enrichir l'analyse avec un fournisseur CVE / MITRE ATT&CK approuvé dès qu'il est configuré.");
        recommendations.Add("Transmettre toute proposition de remédiation à M1 pour arbitrage de politique et autorisation.");

        return recommendations;
    }

    private static string BuildAssessmentText(
        IReadOnlyList<SecurityEvent> events,
        IncidentTimeline timeline,
        IReadOnlyList<string> concordant,
        IReadOnlyList<string> contradictory,
        ConfidenceLevel confidence)
    {
        if (events.Count == 0)
        {
            return "Aucun événement correspondant n'a été fourni ; l'évaluation déterministe est non concluante.";
        }

        return $"Évaluation déterministe fondée sur {events.Count} événement(s), {timeline.CorrelationGroups.Count} groupe(s) de corrélation, " +
               $"{concordant.Count} indice(s) concordant(s) et {contradictory.Count} indice(s) contradictoire(s). " +
               $"Niveau de confiance : {confidence}. Ce constat ne constitue pas un verdict autonome de malveillance.";
    }

    private static IReadOnlyList<CveLookupQuery> ExtractSoftwareQueries(IReadOnlyList<SecurityEvent> events)
    {
        var queries = new List<CveLookupQuery>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var ev in events)
        {
            if (ev.Properties is null)
                continue;

            if (ev.Properties.TryGetValue("CveId", out var explicitCve) &&
                !string.IsNullOrWhiteSpace(explicitCve))
            {
                var cveKey = $"CVE|{explicitCve.Trim()}";
                if (seen.Add(cveKey))
                    queries.Add(new CveLookupQuery(explicitCve.Trim()));
            }

            string? softwareName = null;
            foreach (var nameKey in new[] { "SoftwareName", "Product", "product" })
            {
                if (ev.Properties.TryGetValue(nameKey, out var candidate) && !string.IsNullOrWhiteSpace(candidate))
                {
                    softwareName = candidate;
                    break;
                }
            }

            if (!string.IsNullOrWhiteSpace(softwareName))
            {
                string? version = null;
                foreach (var verKey in new[] { "SoftwareVersion", "Version", "version" })
                {
                    if (ev.Properties.TryGetValue(verKey, out var candidate) && !string.IsNullOrWhiteSpace(candidate))
                    {
                        version = candidate;
                        break;
                    }
                }

                string? publisher = null;
                foreach (var pubKey in new[] { "Publisher", "Vendor", "vendor" })
                {
                    if (ev.Properties.TryGetValue(pubKey, out var candidate) && !string.IsNullOrWhiteSpace(candidate))
                    {
                        publisher = candidate;
                        break;
                    }
                }

                var key = $"{softwareName.Trim()}|{version?.Trim()}|{publisher?.Trim()}";
                if (seen.Add(key))
                    queries.Add(new CveLookupQuery(softwareName.Trim(), version?.Trim(), publisher?.Trim()));
            }
        }

        return queries;
    }

    private static bool IsValidSha256(string? hash)
    {
        if (string.IsNullOrWhiteSpace(hash))
            return false;

        var trimmed = hash.Trim();
        return trimmed.Length == 64 && trimmed.All(Uri.IsHexDigit);
    }

    private static string NormalizePath(string path) => path.Trim().Replace('/', '\\');
}
