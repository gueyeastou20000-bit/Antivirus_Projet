using System.Security.Cryptography;
using System.Text;
using KeySecurity.Contracts.Sandbox;

namespace KeySecurity.Sandbox;

public sealed class StaticSandboxOptions
{
    /// <summary>Au-delà, seul le SHA-256 est calculé et le verdict reste Unknown.</summary>
    public long MaxFileSizeBytes { get; init; } = 256L * 1024 * 1024;

    /// <summary>Risque à partir duquel le verdict passe de Benign à Suspicious.</summary>
    public double SuspiciousThreshold { get; init; } = 0.30;
}

/// <summary>
/// Analyseur de repli M3 : aucune exécution, uniquement des preuves statiques.
/// Garde-fou : sans observation du comportement, il ne rend jamais Malicious,
/// sauf pour le fichier de test EICAR (signature standard et inoffensive).
/// </summary>
public sealed class StaticSandboxAnalyzer : ISandboxAnalyzer
{
    private const int HeaderSize = 512;
    private const int BufferSize = 81920;

    // Chaîne de test EICAR, assemblée à l'exécution pour que ce fichier source ne soit pas lui-même détecté.
    private static readonly byte[] EicarSignature = Encoding.ASCII.GetBytes(
        string.Concat("X5O!P%@AP[4\\PZX54(P^)7CC)7}$", "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!", "$H+H*"));

    private readonly StaticSandboxOptions _options;
    private readonly Func<DateTimeOffset> _utcNow;

    public StaticSandboxAnalyzer(StaticSandboxOptions? options = null, Func<DateTimeOffset>? utcNow = null)
    {
        _options = options ?? new StaticSandboxOptions();
        _utcNow = utcNow ?? (() => DateTimeOffset.UtcNow);
    }

    public async Task<SandboxReport> AnalyzeAsync(SandboxRequest request, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var info = new FileInfo(request.FilePath);
        if (!info.Exists)
            throw new FileNotFoundException("Fichier à analyser introuvable.", request.FilePath);

        var fileName = string.IsNullOrWhiteSpace(request.OriginalFileName) ? info.Name : request.OriginalFileName;

        var header = new byte[HeaderSize];
        var headerLength = 0;
        var entropy = new EntropyCounter();
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buffer = new byte[BufferSize];

        await using (var stream = new FileStream(request.FilePath, FileMode.Open, FileAccess.Read,
                         FileShare.ReadWrite | FileShare.Delete, BufferSize, useAsync: true))
        {
            int read;
            while ((read = await stream.ReadAsync(buffer.AsMemory(), ct)) > 0)
            {
                sha.AppendData(buffer, 0, read);
                entropy.Add(buffer.AsSpan(0, read));
                if (headerLength < HeaderSize)
                {
                    var take = Math.Min(read, HeaderSize - headerLength);
                    Array.Copy(buffer, 0, header, headerLength, take);
                    headerLength += take;
                }
            }
        }

        var sha256 = Convert.ToHexString(sha.GetHashAndReset()).ToLowerInvariant();
        var format = FileFormatDetector.Detect(header.AsSpan(0, headerLength), fileName);
        var entropyValue = entropy.Entropy;

        if (info.Length > _options.MaxFileSizeBytes)
        {
            var oversized = new List<SandboxIndicator>
            {
                new("file_too_large", 0.0, "Fichier trop volumineux pour l'analyse statique.")
            };
            return Build(sha256, SandboxVerdictKind.Unknown, 0.0, 0.0, fileName, info.Length, format, entropyValue, oversized,
                "Analyse impossible : fichier trop volumineux.");
        }

        if (header.AsSpan(0, headerLength).IndexOf(EicarSignature.AsSpan()) >= 0)
        {
            var eicar = new List<SandboxIndicator>
            {
                new("eicar_test_file", 1.0, "Fichier de test antivirus standard EICAR.")
            };
            return Build(sha256, SandboxVerdictKind.Malicious, 1.0, 1.0, fileName, info.Length, format, entropyValue, eicar,
                "Fichier de test EICAR reconnu. Inoffensif, mais traité comme malveillant par convention.");
        }

        var indicators = new List<SandboxIndicator>();

        if (ExtensionRules.HasDoubleExtension(fileName))
            indicators.Add(new("double_extension", 0.50, "Le nom cache une extension exécutable derrière une extension de document."));
        if (ExtensionRules.IsExtensionMismatch(format, fileName))
            indicators.Add(new("extension_mismatch", 0.60, $"Le contenu est de type {format} mais le nom annonce un document ou une image."));

        switch (format)
        {
            case DetectedFormat.Pe:
                indicators.AddRange(PeInspector.Inspect(request.FilePath));
                var signature = await Task.Run(() => AuthenticodeVerifier.Verify(request.FilePath), ct);
                indicators.AddRange(AuthenticodeVerifier.ToIndicators(signature));
                break;
            case DetectedFormat.Zip:
                indicators.AddRange(ZipInspector.Inspect(request.FilePath));
                break;
            case DetectedFormat.Script:
                indicators.Add(new("script_executable_format", 0.10, "Script exécutable : une analyse comportementale est recommandée."));
                break;
        }

        // Les formats déjà compressés ont naturellement une entropie élevée : on ne la compte pas contre eux.
        var compressedFormat = format is DetectedFormat.Zip or DetectedFormat.Pdf;
        if (!compressedFormat && info.Length > 10 * 1024 && entropyValue > 7.5)
            indicators.Add(new("high_entropy", 0.20, $"Entropie globale très élevée ({entropyValue:F2}/8)."));

        var risk = NoisyOr(indicators);
        var kind = risk >= _options.SuspiciousThreshold ? SandboxVerdictKind.Suspicious : SandboxVerdictKind.Benign;
        var confidence = kind == SandboxVerdictKind.Suspicious
            ? Math.Clamp(risk, 0.5, 0.95)
            : Math.Max(0.3, 0.7 - risk);

        return Build(sha256, kind, confidence, risk, fileName, info.Length, format, entropyValue, indicators,
            kind == SandboxVerdictKind.Suspicious
                ? "Indices statiques suspects. Une observation en environnement isolé est recommandée."
                : "Aucun indice statique notable. Cela ne prouve pas l'innocuité du fichier.");
    }

    /// <summary>Combine des poids indépendants en un risque dans [0,1] : 1 - produit(1 - poids).</summary>
    public static double NoisyOr(IEnumerable<SandboxIndicator> indicators)
    {
        var safe = 1.0;
        foreach (var indicator in indicators)
            if (indicator.Weight > 0)
                safe *= 1.0 - Math.Clamp(indicator.Weight, 0, 1);
        return 1.0 - safe;
    }

    private SandboxReport Build(string sha256, SandboxVerdictKind kind, double confidence, double risk, string fileName,
        long size, DetectedFormat format, double entropy, IReadOnlyList<SandboxIndicator> indicators, string summary) =>
        new(new SandboxVerdict(sha256, kind, confidence, SandboxAnalysisMode.StaticOnly, _utcNow()),
            fileName, size, format.ToString(), entropy, risk, indicators, summary);
}
