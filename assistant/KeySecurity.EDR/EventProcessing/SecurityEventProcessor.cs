using KeySecurity.Intelligence.Core.Models;

namespace KeySecurity.EDR.EventProcessing;

public sealed record RejectedEventDiagnostic(
    Guid? EventId,
    string Reason);

public sealed record ProcessActivitySummary(
    string HostId,
    int ProcessId,
    string? ProcessName,
    DateTimeOffset? ProcessStartTime,
    int? ParentProcessId,
    int EventCount,
    bool HasVerifiedStartTime);

public sealed record EventNormalizationResult(
    IReadOnlyList<SecurityEvent> NormalizedEvents,
    IReadOnlyList<RejectedEventDiagnostic> RejectedEvents,
    IReadOnlyList<string> Warnings,
    IReadOnlyList<ProcessActivitySummary> ProcessSummaries,
    int DuplicateEventCount);

/// <summary>
/// Processeur de réception, validation, normalisation et exploitation initiale des événements endpoint.
/// </summary>
public sealed class SecurityEventProcessor
{
    public IReadOnlyList<SecurityEvent> Normalize(IEnumerable<SecurityEvent> incoming)
    {
        return Process(incoming).NormalizedEvents;
    }

    public EventNormalizationResult Process(
        IEnumerable<SecurityEvent> incoming,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(incoming);
        cancellationToken.ThrowIfCancellationRequested();

        var normalized = new List<SecurityEvent>();
        var rejected = new List<RejectedEventDiagnostic>();
        var warnings = new List<string>();
        var seenIds = new HashSet<Guid>();
        var duplicateCount = 0;

        foreach (var raw in incoming)
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (raw is null)
            {
                rejected.Add(new RejectedEventDiagnostic(null, "Événement null ignoré."));
                continue;
            }

            if (raw.EventId == Guid.Empty)
            {
                rejected.Add(new RejectedEventDiagnostic(raw.EventId, "EventId vide (Guid.Empty)."));
                continue;
            }

            if (string.IsNullOrWhiteSpace(raw.HostId))
            {
                rejected.Add(new RejectedEventDiagnostic(raw.EventId, "HostId manquant ou vide."));
                continue;
            }

            if (string.IsNullOrWhiteSpace(raw.EventType))
            {
                rejected.Add(new RejectedEventDiagnostic(raw.EventId, "EventType manquant ou vide."));
                continue;
            }

            if (!seenIds.Add(raw.EventId))
            {
                duplicateCount++;
                warnings.Add($"Événement dupliqué ignoré : {raw.EventId}.");
                continue;
            }

            int? normalizedPid = raw.ProcessId;
            if (raw.ProcessId is <= 0)
            {
                normalizedPid = null;
                warnings.Add($"PID invalide ({raw.ProcessId}) neutralisé sur l'événement {raw.EventId}.");
            }

            if (normalizedPid.HasValue && !raw.ProcessStartTime.HasValue)
            {
                warnings.Add(
                    $"L'événement {raw.EventId} (PID {normalizedPid}) ne contient pas ProcessStartTime ; corrélation de processus restreinte.");
            }

            string? normalizedSha256 = null;
            if (!string.IsNullOrWhiteSpace(raw.Sha256))
            {
                var trimmedHash = raw.Sha256.Trim();
                if (trimmedHash.Length == 64 && trimmedHash.All(Uri.IsHexDigit))
                {
                    normalizedSha256 = trimmedHash.ToLowerInvariant();
                }
                else
                {
                    normalizedSha256 = trimmedHash;
                    warnings.Add($"Empreinte SHA-256 non conforme sur l'événement {raw.EventId}.");
                }
            }

            var cleanEvent = raw with
            {
                Timestamp = raw.Timestamp.ToUniversalTime(),
                HostId = raw.HostId.Trim().ToUpperInvariant(),
                EventType = raw.EventType.Trim(),
                Description = raw.Description?.Trim() ?? string.Empty,
                ProcessId = normalizedPid,
                ProcessName = string.IsNullOrWhiteSpace(raw.ProcessName) ? null : raw.ProcessName.Trim(),
                FilePath = string.IsNullOrWhiteSpace(raw.FilePath) ? null : raw.FilePath.Trim().Replace('/', '\\'),
                Sha256 = normalizedSha256,
                ProcessStartTime = raw.ProcessStartTime?.ToUniversalTime()
            };

            normalized.Add(cleanEvent);
        }

        var ordered = normalized
            .OrderBy(e => e.Timestamp)
            .ThenBy(e => e.EventId)
            .ToArray();

        var processSummaries = BuildProcessSummaries(ordered, cancellationToken);

        return new EventNormalizationResult(
            NormalizedEvents: ordered,
            RejectedEvents: rejected,
            Warnings: warnings.Distinct().ToArray(),
            ProcessSummaries: processSummaries,
            DuplicateEventCount: duplicateCount);
    }

    private static IReadOnlyList<ProcessActivitySummary> BuildProcessSummaries(
        IReadOnlyList<SecurityEvent> events,
        CancellationToken cancellationToken)
    {
        var processEvents = events.Where(e => e.ProcessId is > 0);
        var summaries = new List<ProcessActivitySummary>();

        var grouped = processEvents.GroupBy(e => (
            HostId: e.HostId,
            Pid: e.ProcessId!.Value,
            StartTime: e.ProcessStartTime,
            Name: e.ProcessName?.ToUpperInvariant() ?? string.Empty));

        foreach (var g in grouped)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int? parentPid = null;
            foreach (var ev in g)
            {
                if (ev.Properties is not null &&
                    ev.Properties.TryGetValue("ParentProcessId", out var ppidText) &&
                    int.TryParse(ppidText, out var parsedPpid) &&
                    parsedPpid > 0)
                {
                    parentPid = parsedPpid;
                    break;
                }
            }

            var first = g.First();
            summaries.Add(new ProcessActivitySummary(
                HostId: g.Key.HostId,
                ProcessId: g.Key.Pid,
                ProcessName: first.ProcessName,
                ProcessStartTime: g.Key.StartTime,
                ParentProcessId: parentPid,
                EventCount: g.Count(),
                HasVerifiedStartTime: g.Key.StartTime.HasValue));
        }

        return summaries;
    }
}
