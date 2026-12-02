namespace KeySecurity.Sandbox;

/// <summary>Entropie de Shannon (0 à 8 bits/octet), calculable en flux.</summary>
public sealed class EntropyCounter
{
    private readonly long[] _counts = new long[256];
    private long _total;

    public long Total => _total;

    public void Add(ReadOnlySpan<byte> data)
    {
        foreach (var b in data)
            _counts[b]++;
        _total += data.Length;
    }

    public double Entropy
    {
        get
        {
            if (_total == 0)
                return 0;
            double h = 0;
            foreach (var count in _counts)
            {
                if (count == 0)
                    continue;
                var p = (double)count / _total;
                h -= p * Math.Log2(p);
            }
            return h;
        }
    }

    public static double Compute(ReadOnlySpan<byte> data)
    {
        var counter = new EntropyCounter();
        counter.Add(data);
        return counter.Entropy;
    }
}
