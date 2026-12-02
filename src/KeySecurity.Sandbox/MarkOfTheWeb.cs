namespace KeySecurity.Sandbox;

public sealed record MarkOfTheWebInfo(int? ZoneId, string? HostUrl, string? ReferrerUrl);

/// <summary>
/// Lecture de la marque « Mark of the Web » (flux alternatif Zone.Identifier) que les navigateurs
/// posent sur les fichiers téléchargés : elle contient l'adresse d'origine du fichier. Windows seulement, NTFS seulement.
/// </summary>
public static class MarkOfTheWeb
{
    public static MarkOfTheWebInfo? TryRead(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        if (!OperatingSystem.IsWindows())
            return null;
        try
        {
            return Parse(File.ReadAllText(path + ":Zone.Identifier"));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException)
        {
            return null; // pas de marque (fichier local, autre système de fichiers) ou flux illisible
        }
    }

    public static MarkOfTheWebInfo Parse(string content)
    {
        ArgumentNullException.ThrowIfNull(content);
        int? zone = null;
        string? host = null;
        string? referrer = null;

        foreach (var raw in content.Split('\n'))
        {
            var line = raw.Trim();
            var separator = line.IndexOf('=');
            if (separator <= 0)
                continue;
            var key = line[..separator].Trim();
            var value = line[(separator + 1)..].Trim();
            switch (key.ToLowerInvariant())
            {
                case "zoneid":
                    if (int.TryParse(value, out var parsed))
                        zone = parsed;
                    break;
                case "hosturl":
                    host = value;
                    break;
                case "referrerurl":
                    referrer = value;
                    break;
            }
        }
        return new MarkOfTheWebInfo(zone, host, referrer);
    }

    /// <summary>Première adresse http(s) valide parmi HostUrl puis ReferrerUrl. Ignore « about:internet » et équivalents.</summary>
    public static string? SourceUrl(MarkOfTheWebInfo? info)
    {
        if (info is null)
            return null;
        foreach (var candidate in new[] { info.HostUrl, info.ReferrerUrl })
        {
            if (!string.IsNullOrWhiteSpace(candidate)
                && Uri.TryCreate(candidate, UriKind.Absolute, out var uri)
                && (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps))
                return candidate;
        }
        return null;
    }
}
