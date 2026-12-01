namespace KeySecurity.Ngav;

/// <summary>Combine les signatures et l'analyse statique dans un seul scan de fichier.</summary>
public sealed class FileScanner : IDisposable
{
    private readonly SignatureScanner _signatureScanner;
    private readonly YaraRuleScanner _yaraRuleScanner;
    private readonly bool _ownsYaraRuleScanner;
    private readonly SandboxVerdictCache? _sandboxVerdictCache;
    private bool _disposed;

    public FileScanner(
        SignatureScanner? signatureScanner = null,
        YaraRuleScanner? yaraRuleScanner = null,
        SandboxVerdictCache? sandboxVerdictCache = null)
    {
        _signatureScanner = signatureScanner ?? new SignatureScanner();
        _yaraRuleScanner = yaraRuleScanner ?? new YaraRuleScanner();
        _ownsYaraRuleScanner = yaraRuleScanner is null;
        _sandboxVerdictCache = sandboxVerdictCache;
    }

    /// <summary>Analyse un contenu déjà chargé en mémoire.</summary>
    public ScanResult ScanBytes(byte[] data, string? fileName = null)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(data);

        var signatureResult = _signatureScanner.ScanBytes(data);
        var staticSignals = StaticAnalyzer.Analyze(data);
        var scriptSignals = ScriptAnalyzer.Analyze(data, fileName);
        var yaraSignals = _yaraRuleScanner.Scan(data);
        var sandboxSignal = signatureResult.Sha256 is null
            ? null
            : _sandboxVerdictCache?.ToSignal(signatureResult.Sha256);
        var signals = signatureResult.Signals
            .Concat(staticSignals)
            .Concat(scriptSignals)
            .Concat(yaraSignals);
        if (sandboxSignal is not null)
            signals = signals.Append(sandboxSignal);

        return new ScanResult(signatureResult.Sha256, signals.ToArray(), signatureResult.FuzzyHash);
    }

    /// <summary>Lit un fichier une seule fois, sans l'exécuter, puis lance les analyseurs disponibles.</summary>
    public ScanResult ScanFile(string path)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(path);

        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (stream.Length > SignatureScanner.MaxFileSize)
                return FileTooLarge(stream.Length);

            using var contents = new MemoryStream((int)stream.Length);
            var buffer = new byte[81920];
            int bytesRead;

            while ((bytesRead = stream.Read(buffer, 0, buffer.Length)) > 0)
            {
                if (contents.Length + bytesRead > SignatureScanner.MaxFileSize)
                    return FileTooLarge(contents.Length + bytesRead);

                contents.Write(buffer, 0, bytesRead);
            }

            return ScanBytes(contents.ToArray(), path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new ScanResult(null, []);
        }
    }

    private static ScanResult FileTooLarge(long size) => new(
        null,
        [new DetectionSignal("file_too_large_skipped", 0.0, "static", size.ToString())]);

    public void Dispose()
    {
        if (_disposed)
            return;

        if (_ownsYaraRuleScanner)
            _yaraRuleScanner.Dispose();
        _disposed = true;
    }
}
