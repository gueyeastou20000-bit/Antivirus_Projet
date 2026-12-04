using System.Security.Cryptography;
using System.Text;

namespace KeySecurity.Ngav;

/// <summary>Un indice trouvé par un détecteur. Weight va de 0 à 1.</summary>
public sealed record DetectionSignal(string Name, double Weight, string Group, string? Value = null);

public sealed record ScanResult(
    string? Sha256,
    IReadOnlyList<DetectionSignal> Signals,
    string? FuzzyHash = null);

public sealed record FuzzySignature(string Hash, string Name, int MinimumSimilarity = 85);

public sealed class SignatureScanner
{
    // Un fichier géant ne doit pas faire planter le scanner
    internal const long MaxFileSize = 50L * 1024 * 1024;

    // Chaîne de test EICAR (inoffensive), coupée en morceaux pour que Defender ne bloque pas ce fichier
    private static readonly byte[] EicarPattern = Encoding.ASCII.GetBytes(
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-" + "ANTIVIRUS-TEST-FILE!$H+H*");

    private readonly HashSet<string> _knownBadHashes;
    private readonly FuzzySignature[] _knownFuzzySignatures;

    public SignatureScanner(
        IEnumerable<string>? knownBadSha256 = null,
        IEnumerable<FuzzySignature>? knownFuzzySignatures = null)
    {
        _knownBadHashes = new HashSet<string>(
            knownBadSha256 ?? [], StringComparer.OrdinalIgnoreCase);
        if (_knownBadHashes.Any(hash => hash.Length != 64 || hash.Any(character => !Uri.IsHexDigit(character))))
            throw new ArgumentException("Known SHA-256 signatures must be 64 hexadecimal characters.", nameof(knownBadSha256));
        _knownFuzzySignatures = (knownFuzzySignatures ?? []).ToArray();

        foreach (var signature in _knownFuzzySignatures)
        {
            if (!FuzzyHashing.IsValid(signature.Hash))
                throw new ArgumentException($"Invalid fuzzy signature '{signature.Name}'.", nameof(knownFuzzySignatures));
            if (signature.MinimumSimilarity is < 1 or > 100)
                throw new ArgumentOutOfRangeException(nameof(knownFuzzySignatures), "Similarity thresholds must be between 1 and 100.");
        }
    }

    /// <summary>Analyse un contenu déjà en mémoire.</summary>
    public ScanResult ScanBytes(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);

        var signals = new List<DetectionSignal>();
        var sha256 = Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
        var fuzzyHash = FuzzyHashing.Compute(data);

        if (_knownBadHashes.Contains(sha256))
            signals.Add(new DetectionSignal("known_bad_hash", 1.0, "signature", sha256));

        if (data.AsSpan().IndexOf(EicarPattern) >= 0)
            signals.Add(new DetectionSignal("eicar_test_signature", 1.0, "signature", "EICAR"));

        if (fuzzyHash is not null)
        {
            foreach (var signature in _knownFuzzySignatures)
            {
                var similarity = FuzzyHashing.Compare(fuzzyHash, signature.Hash);
                if (similarity >= signature.MinimumSimilarity)
                    signals.Add(new DetectionSignal(
                        "fuzzy_signature_match",
                        similarity / 100.0,
                        "signature",
                        $"{signature.Name};similarity={similarity}"));
            }
        }

        return new ScanResult(sha256, signals, fuzzyHash);
    }

    /// <summary>Analyse un fichier du disque. Ne plante jamais sur un fichier illisible.</summary>
    public ScanResult ScanFile(string path)
    {
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists)
                return new ScanResult(null, []);

            if (info.Length > MaxFileSize)
                return new ScanResult(null,
                    [new DetectionSignal("file_too_large_skipped", 0.0, "static", info.Length.ToString())]);

            return ScanBytes(File.ReadAllBytes(path));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new ScanResult(null, []);
        }
    }
}
