using KeySecurity.Intelligence.Core.Abstractions;
using KeySecurity.Intelligence.Core.Models;
using KeySecurity.Intelligence.SecurityResearcher.EventAnalysis;
using KeySecurity.XDR.NetworkAnalysis;

namespace KeySecurity.XDR.SourceCorrelation;

public sealed record XdrCorrelationOptions(
    TimeSpan? ProcessCorrelationWindow = null,
    TimeSpan? NetworkCorrelationWindow = null,
    bool RequireMultiSourceForCrossDomainGroup = false);

public sealed record XdrCorrelatedGroup(
    Guid GroupId,
    IReadOnlyList<Guid> EventIds,
    IReadOnlyList<EventSource> InvolvedSources,
    IReadOnlyDictionary<EventSource, int> EventCountBySource,
    IReadOnlyList<CorrelationEvidence> Evidence,
    bool IsMultiSource,
    bool HasVerifiableArtifactLink,
    IReadOnlyList<string> ProvenanceNotes);

public sealed record XdrCorrelationResult(
    DateTimeOffset AnalyzedAt,
    IReadOnlyList<XdrCorrelatedGroup> Groups,
    IReadOnlyList<Guid> UncorrelatedEventIds,
    IReadOnlyList<string> FalsePositiveGuardsApplied);

/// <summary>
/// Moteur de corrélation XDR multi-sources (EDR, NGAV, Sandbox, KDI, Network, SystemAudit).
/// Une simple proximité temporelle sans artefact technique partagé ne crée jamais de corrélation d'attaque.
/// </summary>
public sealed class SourceCorrelationEngine
{
    private readonly IEventCorrelator _baseCorrelator;
    private readonly NetworkEventAnalyzer _networkAnalyzer;

    public SourceCorrelationEngine(
        IEventCorrelator? baseCorrelator = null,
        NetworkEventAnalyzer? networkAnalyzer = null)
    {
        _baseCorrelator = baseCorrelator ?? new HybridEventCorrelator();
        _networkAnalyzer = networkAnalyzer ?? new NetworkEventAnalyzer();
    }

    public IReadOnlyList<SecurityEvent> GetRelatedEvents(
        IEnumerable<SecurityEvent> events,
        string hostId,
        DateTimeOffset from,
        DateTimeOffset to)
    {
        ArgumentNullException.ThrowIfNull(events);
        if (string.IsNullOrWhiteSpace(hostId))
            throw new ArgumentException("L'identifiant d'hôte est requis.", nameof(hostId));
        if (to < from)
            throw new ArgumentException("The end time must be after the start time.");

        var normalizedHost = hostId.Trim();

        return events
            .Where(e => e is not null &&
                        string.Equals(e.HostId.Trim(), normalizedHost, StringComparison.OrdinalIgnoreCase) &&
                        e.Timestamp >= from &&
                        e.Timestamp <= to)
            .OrderBy(e => e.Timestamp)
            .ToArray();
    }

    public async Task<XdrCorrelationResult> CorrelateMultiSourceAsync(
        IReadOnlyCollection<SecurityEvent> events,
        XdrCorrelationOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(events);
        cancellationToken.ThrowIfCancellationRequested();

        options ??= new XdrCorrelationOptions();
        var networkWindow = options.NetworkCorrelationWindow ?? TimeSpan.FromMinutes(10);
        if (networkWindow <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(options), "La fenêtre réseau doit être positive.");

        var effectiveCorrelator = options.ProcessCorrelationWindow.HasValue
            ? new HybridEventCorrelator(options.ProcessCorrelationWindow.Value)
            : _baseCorrelator;

        // Déduplication par EventId en conservant la provenance d'origine.
        var eventList = new List<SecurityEvent>(events.Count);
        var seenIds = new HashSet<Guid>();
        foreach (var ev in events)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (ev is null)
                throw new ArgumentException("La collection contient un événement null.", nameof(events));

            if (seenIds.Add(ev.EventId))
                eventList.Add(ev);
        }

        var guards = new List<string>
        {
            "Proximité temporelle seule explicitement rejetée comme preuve de corrélation.",
            "Indicateurs réseau non publics (loopback, privés, link-local, multicast, documentation, réservés) exclus de la corrélation multi-sources."
        };

        if (eventList.Count == 0)
        {
            return new XdrCorrelationResult(
                DateTimeOffset.UtcNow,
                Array.Empty<XdrCorrelatedGroup>(),
                Array.Empty<Guid>(),
                guards);
        }

        var baseResult = await effectiveCorrelator.CorrelateAsync(eventList, cancellationToken);
        var allEvidence = new List<CorrelationEvidence>();
        allEvidence.AddRange(baseResult.Groups.SelectMany(g => g.Evidence));

        // Ajout de la corrélation par indicateur réseau partagé (même hôte + indicateur externe normalisé + fenêtre bornée).
        var networkObservations = eventList
            .SelectMany(_networkAnalyzer.ExtractIndicators)
            .ToArray();

        var networkGroups = networkObservations
            .GroupBy(o => (o.HostId, o.IndicatorKind, o.NormalizedValue));

        foreach (var netGroup in networkGroups)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var ordered = netGroup.OrderBy(o => o.Timestamp).ToArray();
            for (var i = 0; i < ordered.Length; i++)
            {
                for (var j = i + 1; j < ordered.Length; j++)
                {
                    if (ordered[j].EventId == ordered[i].EventId)
                        continue;

                    var delta = ordered[j].Timestamp - ordered[i].Timestamp;
                    if (delta > networkWindow)
                        break;

                    allEvidence.Add(new CorrelationEvidence(
                        EvidenceId: Guid.NewGuid().ToString("N"),
                        Type: CorrelationType.SharedNetworkIndicator,
                        Description: $"Indicateur réseau partagé ({netGroup.Key.IndicatorKind}={netGroup.Key.NormalizedValue}) sur '{netGroup.Key.HostId}' en {delta.TotalSeconds:F0}s.",
                        RelatedEventIds: [ordered[i].EventId, ordered[j].EventId],
                        Strength: CorrelationStrength.Moderate));
                }
            }
        }

        // Fusion par composantes connexes Union-Find des preuves vérifiables uniquement.
        var indexById = eventList
            .Select((ev, index) => (ev.EventId, index))
            .ToDictionary(x => x.EventId, x => x.index);

        var parent = Enumerable.Range(0, eventList.Count).ToArray();
        var rank = new int[eventList.Count];

        foreach (var evidence in allEvidence)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (evidence.RelatedEventIds.Count < 2)
                continue;

            var firstIdx = indexById[evidence.RelatedEventIds[0]];
            for (var k = 1; k < evidence.RelatedEventIds.Count; k++)
            {
                var nextIdx = indexById[evidence.RelatedEventIds[k]];
                Union(parent, rank, firstIdx, nextIdx);
            }
        }

        var groups = new List<XdrCorrelatedGroup>();
        var correlatedIds = new HashSet<Guid>();

        var components = Enumerable.Range(0, eventList.Count)
            .GroupBy(i => Find(parent, i))
            .Where(g => g.Count() >= 2);

        foreach (var comp in components)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var compEvents = comp
                .Select(i => eventList[i])
                .OrderBy(e => e.Timestamp)
                .ThenBy(e => e.EventId)
                .ToArray();

            var compIdSet = compEvents.Select(e => e.EventId).ToHashSet();
            var compEvidence = allEvidence
                .Where(e => e.RelatedEventIds.All(compIdSet.Contains))
                .ToArray();

            var hasVerifiableArtifact = compEvidence.Any(e =>
                e.Type is CorrelationType.SameFileHash
                    or CorrelationType.SameFilePath
                    or CorrelationType.SameProcess
                    or CorrelationType.SharedNetworkIndicator);

            if (!hasVerifiableArtifact)
                continue;

            var sources = compEvents.Select(e => e.Source).Distinct().ToArray();
            if (options.RequireMultiSourceForCrossDomainGroup && sources.Length < 2)
                continue;

            var countsBySource = compEvents
                .GroupBy(e => e.Source)
                .ToDictionary(g => g.Key, g => g.Count());

            var provenanceNotes = compEvents
                .Select(e => $"[{e.Timestamp:O}] Source={e.Source}, Host={e.HostId}, Type={e.EventType}, EventId={e.EventId}")
                .ToArray();

            foreach (var id in compIdSet)
                correlatedIds.Add(id);

            groups.Add(new XdrCorrelatedGroup(
                GroupId: Guid.NewGuid(),
                EventIds: compEvents.Select(e => e.EventId).ToArray(),
                InvolvedSources: sources,
                EventCountBySource: countsBySource,
                Evidence: compEvidence,
                IsMultiSource: sources.Length >= 2,
                HasVerifiableArtifactLink: hasVerifiableArtifact,
                ProvenanceNotes: provenanceNotes));
        }

        var uncorrelatedIds = eventList
            .Where(e => !correlatedIds.Contains(e.EventId))
            .Select(e => e.EventId)
            .ToArray();

        return new XdrCorrelationResult(
            AnalyzedAt: DateTimeOffset.UtcNow,
            Groups: groups,
            UncorrelatedEventIds: uncorrelatedIds,
            FalsePositiveGuardsApplied: guards);
    }

    private static int Find(int[] parent, int x)
    {
        if (parent[x] != x)
            parent[x] = Find(parent, parent[x]);
        return parent[x];
    }

    private static void Union(int[] parent, int[] rank, int a, int b)
    {
        var ra = Find(parent, a);
        var rb = Find(parent, b);
        if (ra == rb)
            return;

        if (rank[ra] < rank[rb])
            parent[ra] = rb;
        else if (rank[ra] > rank[rb])
            parent[rb] = ra;
        else
        {
            parent[rb] = ra;
            rank[ra]++;
        }
    }
}
