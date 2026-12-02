using KeySecurity.Contracts.Sandbox;

namespace KeySecurity.Sandbox;

public sealed class IsolatedSandboxOptions
{
    /// <summary>Durée d'observation du fichier une fois lancé.</summary>
    public TimeSpan ObservationDuration { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>Par défaut, seuls les fichiers jugés Suspicious par l'analyse statique sont exécutés.</summary>
    public bool RunOnBenign { get; init; } = false;

    /// <summary>Risque à partir duquel le verdict devient Malicious.</summary>
    public double MaliciousThreshold { get; init; } = 0.85;

    public double SuspiciousThreshold { get; init; } = 0.30;
}

/// <summary>
/// Analyse statique d'abord ; si le fichier est suspect et exécutable, l'observe dans un environnement isolé.
/// Une seule exécution isolée à la fois (Windows Sandbox n'autorise qu'une instance).
/// En cas d'échec de l'isolation, le rapport statique est retourné tel quel, avec l'indicateur isolation_unavailable.
/// </summary>
public sealed class IsolatedSandboxAnalyzer : ISandboxAnalyzer, IDisposable
{
    private static readonly HashSet<string> ScriptExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".bat", ".cmd", ".hta"
    };

    private readonly ISandboxAnalyzer _static;
    private readonly IIsolationBackend _backend;
    private readonly IsolatedSandboxOptions _options;
    private readonly Func<DateTimeOffset> _utcNow;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public IsolatedSandboxAnalyzer(ISandboxAnalyzer staticAnalyzer, IIsolationBackend backend,
        IsolatedSandboxOptions? options = null, Func<DateTimeOffset>? utcNow = null)
    {
        _static = staticAnalyzer ?? throw new ArgumentNullException(nameof(staticAnalyzer));
        _backend = backend ?? throw new ArgumentNullException(nameof(backend));
        _options = options ?? new IsolatedSandboxOptions();
        _utcNow = utcNow ?? (() => DateTimeOffset.UtcNow);
    }

    public async Task<SandboxReport> AnalyzeAsync(SandboxRequest request, CancellationToken ct = default)
    {
        var report = await _static.AnalyzeAsync(request, ct);

        var worthRunning = report.Verdict.Kind == SandboxVerdictKind.Suspicious
            || (report.Verdict.Kind == SandboxVerdictKind.Benign && _options.RunOnBenign);
        if (!worthRunning)
            return report;

        var runFileName = ChooseRunFileName(request, report);
        if (runFileName is null)
            return report;

        BehaviorObservation? observation = null;
        await _gate.WaitAsync(ct);
        try
        {
            observation = await _backend.RunAsync(new IsolationRun(request.FilePath, runFileName, _options.ObservationDuration), ct);
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException or UnauthorizedAccessException
            or TimeoutException or System.ComponentModel.Win32Exception)
        {
            observation = null;
        }
        finally
        {
            _gate.Release();
        }

        if (observation is null || !observation.Executed)
        {
            var reason = observation?.Error is { Length: > 0 } error
                ? $"Exécution isolée en échec : {error}"
                : "Environnement isolé indisponible ou sans résultat.";
            return report with
            {
                Indicators = report.Indicators.Append(new SandboxIndicator("isolation_unavailable", 0.0, reason)).ToList()
            };
        }

        var all = report.Indicators.Concat(BehaviorScorer.Score(observation)).ToList();
        var risk = StaticSandboxAnalyzer.NoisyOr(all);
        var ransomware = all.Any(i => i.Name == "ransomware_like_activity");

        SandboxVerdictKind kind;
        double confidence;
        if (ransomware || risk >= _options.MaliciousThreshold)
        {
            kind = SandboxVerdictKind.Malicious;
            confidence = Math.Clamp(risk, 0.70, 0.99);
        }
        else if (risk >= _options.SuspiciousThreshold)
        {
            kind = SandboxVerdictKind.Suspicious;
            confidence = Math.Clamp(risk, 0.50, 0.95);
        }
        else
        {
            kind = SandboxVerdictKind.Benign;
            confidence = Math.Max(0.40, 0.80 - risk);
        }

        var summary = kind switch
        {
            SandboxVerdictKind.Malicious => "Comportement malveillant observé en environnement isolé.",
            SandboxVerdictKind.Suspicious => "Exécution isolée : indices suspects, sans comportement clairement malveillant.",
            _ => $"Aucun comportement notable pendant {(int)_options.ObservationDuration.TotalSeconds} s d'observation. Un fichier qui attend avant d'agir peut passer inaperçu."
        };

        return report with
        {
            Verdict = new SandboxVerdict(report.Verdict.Sha256, kind, confidence, SandboxAnalysisMode.Isolated, _utcNow()),
            RiskScore = risk,
            Indicators = all,
            Summary = summary
        };
    }

    /// <summary>Choisit le nom sous lequel exécuter le fichier, d'après son contenu réel. Null si on ne sait pas l'exécuter.</summary>
    internal static string? ChooseRunFileName(SandboxRequest request, SandboxReport report)
    {
        var name = string.IsNullOrWhiteSpace(request.OriginalFileName) ? Path.GetFileName(request.FilePath) : request.OriginalFileName;
        var extension = Path.GetExtension(name);

        if (report.FileFormat == nameof(DetectedFormat.Pe))
            return string.Equals(extension, ".dll", StringComparison.OrdinalIgnoreCase) ? null : "sample.exe";
        if (report.FileFormat == nameof(DetectedFormat.Script) && ScriptExtensions.Contains(extension))
            return "sample" + extension.ToLowerInvariant();
        return null;
    }

    public void Dispose() => _gate.Dispose();
}
