using KeySecurity.Contracts.Sandbox;

namespace KeySecurity.Sandbox;

/// <summary>Règles sur les noms d'entrées d'une archive, partagées entre l'analyse complète et l'analyse partielle.</summary>
public static class ZipNameRules
{
    public static IReadOnlyList<SandboxIndicator> Inspect(IEnumerable<string> entryNames)
    {
        ArgumentNullException.ThrowIfNull(entryNames);
        string? traversal = null;
        string? executable = null;
        string? doubleExtension = null;

        foreach (var original in entryNames)
        {
            var name = original.Replace('\\', '/');
            if (name.EndsWith('/'))
                continue;

            if (traversal is null && (name.StartsWith('/') || name.Split('/').Contains("..")
                || (name.Length > 1 && name[1] == ':')))
                traversal = original;
            if (executable is null && ExtensionRules.IsExecutableName(name))
                executable = original;
            if (doubleExtension is null && ExtensionRules.HasDoubleExtension(Path.GetFileName(name)))
                doubleExtension = original;
        }

        var indicators = new List<SandboxIndicator>();
        if (traversal is not null)
            indicators.Add(new("archive_path_traversal", 0.60, $"Entrée avec chemin dangereux (zip-slip) : {traversal}."));
        if (executable is not null)
            indicators.Add(new("archive_contains_executable", 0.30, $"L'archive contient un exécutable ou un script : {executable}."));
        if (doubleExtension is not null)
            indicators.Add(new("archive_double_extension", 0.40, $"Entrée à double extension : {doubleExtension}."));
        return indicators;
    }
}
