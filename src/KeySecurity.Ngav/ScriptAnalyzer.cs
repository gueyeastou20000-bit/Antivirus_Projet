using System.Text;

namespace KeySecurity.Ngav;

/// <summary>
/// Recherche des motifs suspects dans les scripts sans les exécuter.
/// Les signaux sont des indices heuristiques et ne constituent pas seuls un verdict.
/// </summary>
internal static class ScriptAnalyzer
{
    private static readonly HashSet<string> SupportedExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".ps1", ".psm1", ".bat", ".cmd", ".js", ".jse", ".vbs", ".vbe", ".wsf"
    };

    public static IReadOnlyList<DetectionSignal> Analyze(byte[] data, string? fileName)
    {
        if (data.Length == 0 || string.IsNullOrWhiteSpace(fileName))
            return [];

        var extension = Path.GetExtension(fileName);
        if (!SupportedExtensions.Contains(extension))
            return [];

        string contents;
        using (var stream = new MemoryStream(data, writable: false))
        using (var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true))
            contents = reader.ReadToEnd();

        var hasEncodedCommand = IsPowerShell(extension) &&
            Contains(contents, "-encodedcommand");
        var hasDynamicExecution = IsPowerShell(extension)
            ? ContainsAny(contents, "invoke-expression", "iex ", "iex(")
            : ContainsAny(contents, "eval(", "eval ", "execute(", "execute ");
        var hasRemoteRetrieval = IsPowerShell(extension)
            ? ContainsAny(contents, "downloadstring", "downloadfile", "invoke-webrequest", "start-bitstransfer")
            : ContainsAny(contents, "xmlhttp", "xmlhttprequest", "winhttp", "adodb.stream", "curl ", "wget ");

        var signals = new List<DetectionSignal>();
        if (hasEncodedCommand)
            signals.Add(new DetectionSignal("encoded_powershell_command", 0.35, "heuristic", "-EncodedCommand"));
        if (hasDynamicExecution)
            signals.Add(new DetectionSignal("dynamic_script_execution", 0.2, "heuristic"));
        if (hasRemoteRetrieval)
            signals.Add(new DetectionSignal("script_remote_content_retrieval", 0.15, "heuristic"));
        if (hasRemoteRetrieval && (hasDynamicExecution || hasEncodedCommand))
            signals.Add(new DetectionSignal("script_retrieval_with_dynamic_execution", 0.6, "heuristic"));

        return signals;
    }

    private static bool IsPowerShell(string extension) =>
        extension.Equals(".ps1", StringComparison.OrdinalIgnoreCase) ||
        extension.Equals(".psm1", StringComparison.OrdinalIgnoreCase);

    private static bool Contains(string contents, string value) =>
        contents.Contains(value, StringComparison.OrdinalIgnoreCase);

    private static bool ContainsAny(string contents, params string[] values) =>
        values.Any(value => Contains(contents, value));
}
