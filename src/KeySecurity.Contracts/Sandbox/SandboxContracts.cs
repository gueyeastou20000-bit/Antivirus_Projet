namespace KeySecurity.Contracts.Sandbox;

/// <summary>Verdict d'analyse M3. Unknown = analyse impossible ou incomplète (jamais une preuve d'innocuité).</summary>
public enum SandboxVerdictKind { Unknown, Benign, Suspicious, Malicious }

/// <summary>StaticOnly = analyse sans exécution (repli). Isolated = exécution observée en environnement isolé.</summary>
public enum SandboxAnalysisMode { StaticOnly, Isolated }

/// <summary>Demande d'analyse d'un fichier. FilePath doit être lisible par le processus M3.</summary>
public sealed record SandboxRequest(
    string FilePath,
    string? OriginalFileName = null,
    string? SourceUrl = null,
    string? CorrelationId = null);

/// <summary>Un signal observé (nom stable en snake_case, poids entre 0 et 1, description lisible).</summary>
public sealed record SandboxIndicator(string Name, double Weight, string Description);

/// <summary>Verdict compact, pensé pour être mis en cache par SHA-256 (voir SandboxVerdictCache de M2).</summary>
public sealed record SandboxVerdict(
    string Sha256,
    SandboxVerdictKind Kind,
    double Confidence,
    SandboxAnalysisMode Mode,
    DateTimeOffset AnalyzedAt);

/// <summary>Rapport complet. RiskScore est dans [0,1] ; Confidence (dans Verdict) mesure la fiabilité du verdict.</summary>
public sealed record SandboxReport(
    SandboxVerdict Verdict,
    string FileName,
    long FileSize,
    string FileFormat,
    double Entropy,
    double RiskScore,
    IReadOnlyList<SandboxIndicator> Indicators,
    string Summary);

/// <summary>API "analyse sandbox" exposée à M2 et M4. Ne supprime ni ne met en quarantaine : M3 ne décide jamais seul.</summary>
public interface ISandboxAnalyzer
{
    Task<SandboxReport> AnalyzeAsync(SandboxRequest request, CancellationToken ct = default);
}

/// <summary>Score de confiance KDI dans [0,1] : 1 = source et fichier dignes de confiance, 0 = à rejeter.</summary>
public sealed record KdiScore(string Sha256, double Trust, IReadOnlyList<string> Reasons);

/// <summary>Analyse d'un téléchargement, exposée à M2 et M4.</summary>
public interface IDownloadAnalyzer
{
    Task<KdiScore> ScoreAsync(SandboxRequest request, CancellationToken ct = default);
}
