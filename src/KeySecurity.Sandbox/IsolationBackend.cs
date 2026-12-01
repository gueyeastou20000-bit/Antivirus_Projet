namespace KeySecurity.Sandbox;

/// <summary>Fichier à exécuter dans l'environnement isolé. RunFileName est un nom contrôlé par M3 (ex. "sample.exe").</summary>
public sealed record IsolationRun(string SamplePath, string RunFileName, TimeSpan Duration);

/// <summary>
/// Technique d'isolation interchangeable (Windows Sandbox, VMware, Hyper-V...).
/// Retourne null si l'environnement est indisponible ou n'a produit aucun résultat exploitable.
/// </summary>
public interface IIsolationBackend
{
    Task<BehaviorObservation?> RunAsync(IsolationRun run, CancellationToken ct);
}
