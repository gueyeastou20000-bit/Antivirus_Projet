using KeySecurity.Intelligence.Core.Abstractions;
using KeySecurity.Intelligence.Core.Models;

namespace KeySecurity.Intelligence.SecurityResearcher;

// Initial deterministic implementation. External CVE / ATT&CK enrichment can be added later.
public sealed class BasicSecurityResearcher : IResearcher
{
    public Task<InvestigationReport> InvestigateAsync(
        SecurityIncident incident,
        IReadOnlyCollection<SecurityEvent> events,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var related = events
            .Where(e => incident.EventIds.Contains(e.EventId))
            .OrderBy(e => e.Timestamp)
            .ToArray();

        var findings = related
            .Select(e => $"{e.Timestamp:O} | {e.Source} | {e.EventType}: {e.Description}")
            .ToArray();

        var evidence = related.Select(e => new ThreatEvidence(
            EvidenceId: e.EventId.ToString("N"),
            Category: e.Source.ToString(),
            Description: e.Description,
            SourceEventId: e.EventId.ToString(),
            ObservedValue: e.ProcessName ?? e.FilePath)).ToArray();

        var report = new InvestigationReport(
            Guid.NewGuid(),
            DateTimeOffset.UtcNow,
            incident.IncidentId,
            $"Investigation of incident '{incident.Title}'.",
            related.Length == 0
                ? "No matching event was supplied; the assessment is inconclusive."
                : $"{related.Length} related event(s) were examined. This is an initial rule-based assessment, not a malware verdict.",
            related.Length == 0 ? ConfidenceLevel.Low : ConfidenceLevel.Moderate,
            findings,
            ["No external threat-intelligence enrichment has been performed."],
            ["Validate the source events.", "Enrich with approved CVE and MITRE ATT&CK references when available."],
            evidence);

        return Task.FromResult(report);
    }
}
