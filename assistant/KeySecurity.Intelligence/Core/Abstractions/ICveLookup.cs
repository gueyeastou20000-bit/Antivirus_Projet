using KeySecurity.Intelligence.Core.Models;

namespace KeySecurity.Intelligence.Core.Abstractions;

/// <summary>
/// Contrat extensible du service de recherche des vulnérabilités CVE.
/// Ne doit jamais inventer ou simuler des vulnérabilités lorsqu'aucun fournisseur n'est configuré.
/// </summary>
public interface ICveLookup
{
    bool IsConfigured { get; }
    string ProviderName { get; }

    Task<CveLookupResult> LookupAsync(
        CveLookupQuery query,
        CancellationToken cancellationToken = default);
}
