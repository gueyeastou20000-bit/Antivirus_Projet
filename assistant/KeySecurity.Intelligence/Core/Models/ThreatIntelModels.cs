namespace KeySecurity.Intelligence.Core.Models;

/// <summary>
/// Requête de recherche de vulnérabilités CVE pour un composant logiciel collecté.
/// </summary>
public sealed record CveLookupQuery(
    string SoftwareName,
    string? Version = null,
    string? Publisher = null);

/// <summary>
/// Référence CVE retournée par un fournisseur configuré (jamais inventée par M4).
/// </summary>
public sealed record CveAdvisoryReference(
    string CveId,
    string Summary,
    string? Severity,
    string SourceProvider,
    string? MatchedSoftware = null);

/// <summary>
/// Résultat d'une interrogation CVE précisant si une source externe était disponible.
/// </summary>
public sealed record CveLookupResult(
    bool IsAvailable,
    string ProviderName,
    IReadOnlyList<CveAdvisoryReference> Matches,
    string? LimitationNote = null);

/// <summary>
/// Correspondance MITRE ATT&CK retournée par un fournisseur configuré.
/// </summary>
public sealed record AttackMappingReference(
    string TechniqueId,
    string TechniqueName,
    string Tactic,
    string SourceProvider,
    IReadOnlyList<Guid> RelatedEventIds,
    string Rationale);

/// <summary>
/// Résultat d'une correspondance MITRE ATT&CK précisant la disponibilité réelle du référentiel.
/// </summary>
public sealed record AttackMappingResult(
    bool IsAvailable,
    string ProviderName,
    IReadOnlyList<AttackMappingReference> Mappings,
    string? LimitationNote = null);
