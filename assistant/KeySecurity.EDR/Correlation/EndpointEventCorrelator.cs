using KeySecurity.Intelligence.Core.Abstractions;
using KeySecurity.Intelligence.Core.Models;
using KeySecurity.Intelligence.SecurityResearcher.EventAnalysis;

namespace KeySecurity.EDR.Correlation;

public sealed record AlertCorrelationLink(
    Guid AlertId,
    Guid CorrelationGroupId,
    IReadOnlyList<Guid> MatchedEventIds,
    string MatchBasis);

public sealed record EdrCorrelationResult(
    CorrelationResult EventCorrelation,
    IReadOnlyList<AlertCorrelationLink> AlertLinks);

/// <summary>
/// Corrélateur EDR : regroupe la télémétrie endpoint selon l'identité stricte de processus
/// (HostId normalisé, ProcessId &gt; 0, ProcessName normalisé, ProcessStartTime obligatoire)
/// et corrèle les alertes avec les groupes d'événements.
///
/// Comparaison des règles temporelles entre <see cref="Correlate"/> et <see cref="HybridEventCorrelator"/> :
/// 1. Protection PID : identique sur les deux moteurs (exige ProcessId &gt; 0, HostId, ProcessName et ProcessStartTime).
/// 2. Fenêtre temporelle :
///    - <see cref="Correlate"/> utilise une fenêtre glissante entre le dernier événement du groupe (<c>g[^1].Timestamp</c>)
///      et l'événement courant (<c>current.Timestamp - g[^1].Timestamp &lt;= window</c>), permettant un chaînage
///      tant que chaque écart consécutif reste dans la fenêtre (paramètre <c>window</c> explicite).
///    - <see cref="HybridEventCorrelator"/> applique une comparaison pair-à-pair (<c>ordered[j] - ordered[i] &lt;= maxWindow</c>)
///      suivie d'une fermeture transitive Union-Find (fenêtre par défaut : 5 minutes), ce qui produit les mêmes
///      composantes connexes chaînées sur l'axe temporel pour les événements de même identité de processus.
/// 3. Différences conservées volontairement :
///    - <see cref="Correlate"/> retourne également les groupes isolés de taille 1 et ignore les événements sans ProcessId/ProcessStartTime.
///    - <see cref="CorrelateWithAlertsAsync"/> délègue à <see cref="HybridEventCorrelator"/>, qui exclut les événements isolés
///      dans <c>UncorrelatedEventIds</c> et applique en plus les règles <c>SameFileHash</c> et <c>SameFilePath</c>.
/// </summary>
public sealed class EndpointEventCorrelator
{
    public IReadOnlyList<IReadOnlyList<SecurityEvent>> Correlate(
        IEnumerable<SecurityEvent> source,
        TimeSpan window)
    {
        ArgumentNullException.ThrowIfNull(source);
        if (window <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(window));

        var ordered = source
            .Where(e => e is not null &&
                        !string.IsNullOrWhiteSpace(e.HostId) &&
                        e.ProcessId is > 0 &&
                        e.ProcessStartTime.HasValue)
            .OrderBy(e => e.Timestamp)
            .ToArray();

        var groups = new List<List<SecurityEvent>>();

        foreach (var current in ordered)
        {
            var group = groups.LastOrDefault(g =>
                string.Equals(g[0].HostId.Trim(), current.HostId.Trim(), StringComparison.OrdinalIgnoreCase) &&
                g[0].ProcessId == current.ProcessId &&
                g[0].ProcessStartTime == current.ProcessStartTime &&
                string.Equals(
                    g[0].ProcessName?.Trim() ?? string.Empty,
                    current.ProcessName?.Trim() ?? string.Empty,
                    StringComparison.OrdinalIgnoreCase) &&
                current.Timestamp - g[^1].Timestamp <= window);

            if (group is null)
                groups.Add([current]);
            else
                group.Add(current);
        }

        return groups.Select(g => (IReadOnlyList<SecurityEvent>)g).ToArray();
    }

    public async Task<EdrCorrelationResult> CorrelateWithAlertsAsync(
        IReadOnlyCollection<SecurityEvent> source,
        IReadOnlyCollection<SecurityAlert>? alerts = null,
        TimeSpan? window = null,
        IEventCorrelator? eventCorrelator = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        cancellationToken.ThrowIfCancellationRequested();

        var effectiveCorrelator = eventCorrelator ?? new HybridEventCorrelator(window);
        var correlation = await effectiveCorrelator.CorrelateAsync(source, cancellationToken);

        var alertLinks = new List<AlertCorrelationLink>();
        if (alerts is { Count: > 0 })
        {
            foreach (var alert in alerts)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (alert is null)
                    continue;

                var alertEventSet = alert.RelatedEventIds.ToHashSet();
                foreach (var group in correlation.Groups)
                {
                    var matched = group.EventIds.Where(alertEventSet.Contains).ToArray();
                    if (matched.Length > 0)
                    {
                        alertLinks.Add(new AlertCorrelationLink(
                            alert.AlertId,
                            group.GroupId,
                            matched,
                            "DirectEventIdMatch"));
                    }
                }
            }
        }

        return new EdrCorrelationResult(correlation, alertLinks);
    }
}
