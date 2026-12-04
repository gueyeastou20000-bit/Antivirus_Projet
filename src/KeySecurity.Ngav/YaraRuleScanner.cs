using libyaraNET;

namespace KeySecurity.Ngav;

/// <summary>Scanne des octets avec des règles YARA compilées par libyara.</summary>
public sealed class YaraRuleScanner : IDisposable
{
    private const string DemoRule = """
        rule KeySecurity_Demo_Marker
        {
            meta:
                description = "Benign marker used to demonstrate YARA integration"
            strings:
                $marker = "KEYSECURITY_DEMO_YARA_MARKER_7F3A"
            condition:
                $marker
        }
        """;

    private readonly object _scanLock = new();
    private readonly YaraContext _context;
    private readonly Rules _rules;
    private readonly Scanner _scanner = new();
    private bool _disposed;

    public YaraRuleScanner(IEnumerable<string>? ruleFiles = null)
    {
        _context = new YaraContext();
        try
        {
            using var compiler = new Compiler();
            compiler.AddRuleString(DemoRule);

            foreach (var path in (ruleFiles ?? []).Select(Path.GetFullPath).Distinct(StringComparer.OrdinalIgnoreCase))
            {
                if (!File.Exists(path))
                    throw new FileNotFoundException("YARA rule file was not found.", path);

                if (!Path.GetExtension(path).Equals(".yar", StringComparison.OrdinalIgnoreCase) &&
                    !Path.GetExtension(path).Equals(".yara", StringComparison.OrdinalIgnoreCase))
                    throw new ArgumentException($"YARA rule file must use .yar or .yara: {path}", nameof(ruleFiles));

                compiler.AddRuleFile(path);
            }

            _rules = compiler.GetRules();
        }
        catch
        {
            _context.Dispose();
            throw;
        }
    }

    public IReadOnlyList<DetectionSignal> Scan(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        if (data.Length == 0)
            return [];

        lock (_scanLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return _scanner.ScanMemory(data, _rules)
                .Select(result => new DetectionSignal(
                    "yara_rule_match",
                    0.95,
                    "signature",
                    result.MatchingRule.Identifier))
                .ToArray();
        }
    }

    public void Dispose()
    {
        lock (_scanLock)
        {
            if (_disposed)
                return;

            _rules.Dispose();
            _context.Dispose();
            _disposed = true;
        }
    }
}
