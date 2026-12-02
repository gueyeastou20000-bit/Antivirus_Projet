using KeySecurity.EDR.Correlation;
using KeySecurity.EDR.EventProcessing;
using KeySecurity.EDR.IncidentDetection;
using KeySecurity.Intelligence.Core.Abstractions;
using KeySecurity.Intelligence.Core.Models;

namespace KeySecurity.EDR;

public sealed record EdrPipelineResult(
    DateTimeOffset ProcessedAt,
    EventNormalizationResult Normalization,
    EdrCorrelationResult Correlation,
    IReadOnlyList<SecurityIncident> IncidentCandidates,
    IReadOnlyList<string> TraceabilityNotes);

/// <summary>
/// Pipeline complet de traitement EDR : réception, normalisation, exploitation des processus,
/// corrélation avec les alertes et construction traçable des incidents candidats.
/// </summary>
public sealed class EdrAnalysisPipeline
{
    private readonly SecurityEventProcessor _processor;
    private readonly EndpointEventCorrelator _correlator;
    private readonly IncidentCandidateFactory _incidentFactory;
    private readonly IEventCorrelator? _customEventCorrelator;

    public EdrAnalysisPipeline(
        SecurityEventProcessor? processor = null,
        EndpointEventCorrelator? correlator = null,
        IncidentCandidateFactory? incidentFactory = null,
        IEventCorrelator? customEventCorrelator = null)
    {
        _processor = processor ?? new SecurityEventProcessor();
        _correlator = correlator ?? new EndpointEventCorrelator();
        _incidentFactory = incidentFactory ?? new IncidentCandidateFactory();
        _customEventCorrelator = customEventCorrelator;
    }

    public async Task<EdrPipelineResult> ProcessAsync(
        IEnumerable<SecurityEvent> incomingEvents,
        IReadOnlyCollection<SecurityAlert>? alerts = null,
        TimeSpan? processWindow = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(incomingEvents);
        cancellationToken.ThrowIfCancellationRequested();

        var normalization = _processor.Process(incomingEvents, cancellationToken);
        var correlation = await _correlator.CorrelateWithAlertsAsync(
            normalization.NormalizedEvents,
            alerts,
            processWindow,
            _customEventCorrelator,
            cancellationToken);

        var candidates = new List<SecurityIncident>();
        foreach (var group in correlation.EventCorrelation.Groups)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var groupEvents = normalization.NormalizedEvents
                .Where(e => group.EventIds.Contains(e.EventId))
                .ToArray();

            if (groupEvents.Length == 0)
                continue;

            var hostLabel = groupEvents[0].HostId;
            var title = $"Activité endpoint corrélée sur {hostLabel} ({groupEvents.Length} événement(s))";

            candidates.Add(_incidentFactory.CreateFromCorrelation(
                title,
                group,
                normalization.NormalizedEvents,
                alerts,
                overrideSeverity: null,
                cancellationToken));
        }

        var notes = new List<string>
        {
            $"Événements normalisés : {normalization.NormalizedEvents.Count}, rejetés : {normalization.RejectedEvents.Count}, doublons : {normalization.DuplicateEventCount}.",
            $"Groupes corrélés : {correlation.EventCorrelation.Groups.Count}, alertes reliées : {correlation.AlertLinks.Count}, incidents candidats : {candidates.Count}."
        };
        notes.AddRange(normalization.Warnings);

        return new EdrPipelineResult(
            ProcessedAt: DateTimeOffset.UtcNow,
            Normalization: normalization,
            Correlation: correlation,
            IncidentCandidates: candidates,
            TraceabilityNotes: notes);
    }
}
