using System.Numerics;

namespace KeySecurity.Ngav;

/// <summary>SimHash sur fenêtres d'octets pour rechercher des contenus proches.</summary>
public static class FuzzyHashing
{
    private const int WindowSize = 5;
    private const int MinimumInputLength = 32;
    private const int MaximumSampledFeatures = 200_000;

    public static string? Compute(ReadOnlySpan<byte> data)
    {
        if (data.Length < MinimumInputLength)
            return null;

        Span<int> votes = stackalloc int[64];
        var windowSize = Math.Min(WindowSize, data.Length);
        var rolling = InitialWindowHash(data[..windowSize]);
        var lastStart = data.Length - windowSize;
        var highestPower = Pow257(windowSize - 1);
        var featureCount = lastStart + 1;
        var samplingBits = featureCount <= MaximumSampledFeatures
            ? 0
            : (int)Math.Ceiling(Math.Log2((double)featureCount / MaximumSampledFeatures));
        var samplingMask = samplingBits == 0 ? 0UL : (1UL << samplingBits) - 1;

        for (var start = 0; ; start++)
        {
            // Le filtre dépend du contenu de la fenêtre, pas de sa position : une insertion locale
            // ne décale donc pas tous les échantillons d'un grand fichier.
            if (samplingMask == 0 || (rolling & samplingMask) == 0 || start == 0 || start == lastStart)
                AddFeature(votes, Avalanche(rolling));
            if (start == lastStart)
                break;

            rolling = unchecked((rolling - (ulong)data[start] * highestPower) * 257 + data[start + windowSize]);
        }

        ulong fingerprint = 0;
        for (var bit = 0; bit < votes.Length; bit++)
        {
            if (votes[bit] >= 0)
                fingerprint |= 1UL << bit;
        }

        return fingerprint.ToString("x16");
    }

    public static int Compare(string left, string right)
    {
        if (!IsValid(left) || !IsValid(right))
            throw new ArgumentException("Fuzzy hashes must be 16 hexadecimal characters.");

        var leftValue = Convert.ToUInt64(left, 16);
        var rightValue = Convert.ToUInt64(right, 16);
        var differentBits = BitOperations.PopCount(leftValue ^ rightValue);
        return (64 - differentBits) * 100 / 64;
    }

    public static bool IsValid(string? value) =>
        value is { Length: 16 } && value.All(Uri.IsHexDigit);

    private static ulong InitialWindowHash(ReadOnlySpan<byte> window)
    {
        ulong hash = 0;
        foreach (var value in window)
            hash = unchecked(hash * 257 + value);
        return hash;
    }

    private static ulong Pow257(int exponent)
    {
        ulong result = 1;
        for (var index = 0; index < exponent; index++)
            result = unchecked(result * 257);
        return result;
    }

    private static ulong Avalanche(ulong value)
    {
        value ^= value >> 33;
        value = unchecked(value * 0xff51afd7ed558ccdUL);
        value ^= value >> 33;
        value = unchecked(value * 0xc4ceb9fe1a85ec53UL);
        return value ^ (value >> 33);
    }

    private static void AddFeature(Span<int> votes, ulong feature)
    {
        for (var bit = 0; bit < 64; bit++)
            votes[bit] += (feature & (1UL << bit)) != 0 ? 1 : -1;
    }
}
