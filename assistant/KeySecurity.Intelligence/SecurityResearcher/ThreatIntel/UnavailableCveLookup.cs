using KeySecurity.Intelligence.Core.Abstractions;
using KeySecurity.Intelligence.Core.Models;

namespace KeySecurity.Intelligence.SecurityResearcher.ThreatIntel;

/// <summary>
/// Implémentation par défaut lorsque aucune base CVE externe n'est configurée.
/// Ne simule aucune connexion et ne fabrique aucune vulnérabilité.
/// </summary>
public sealed class UnavailableCveLookup : ICveLookup
{
    public bool IsConfigured => false;
    public string ProviderName => "None (unconfigured)";

    public Task<CveLookupResult> LookupAsync(
        CveLookupQuery query,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(query);
        cancellationToken.ThrowIfCancellationRequested();

        return Task.FromResult(new CveLookupResult(
            IsAvailable: false,
            ProviderName: ProviderName,
            Matches: Array.Empty<CveAdvisoryReference>(),
            LimitationNote: "Aucune base CVE externe n'est intégrée ou configurée ; aucune correspondance CVE n'a été simulée."));
    }
}
