namespace KeySecurity.Intelligence.Core.Models;

/// <summary>
/// Fait technique directement observé dans un événement ou une preuve de corrélation.
/// </summary>
public sealed record ObservedFact(
    string FactId,
    string Category,
    string Description,
    string SourceEventId,
    string? ObservedValue = null);

/// <summary>
/// Hypothèse analytique prudente dérivée des faits observés (distincte d'un fait établi).
/// </summary>
public sealed record AnalyticalHypothesis(
    string HypothesisId,
    string Statement,
    ConfidenceLevel Confidence,
    IReadOnlyList<string> SupportingFactIds,
    string VerificationCriteria,
    bool IsConfirmed = false);
