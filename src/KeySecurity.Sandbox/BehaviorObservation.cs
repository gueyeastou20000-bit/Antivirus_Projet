using System.Text.Json;

namespace KeySecurity.Sandbox;

/// <summary>Ce que le script d'observation a vu dans l'environnement isolé. Données non fiables : toujours validées à la lecture.</summary>
public sealed record BehaviorObservation(
    bool Executed,
    bool TimedOut,
    IReadOnlyList<string> SpawnedProcesses,
    int FilesCreatedCount,
    IReadOnlyList<string> DroppedExecutables,
    int CanaryFilesModified,
    IReadOnlyList<string> RunKeysAdded,
    IReadOnlyList<string> ScheduledTasksAdded,
    IReadOnlyList<string> StartupFilesAdded,
    IReadOnlyList<string> NetworkAttempts,
    string? Error)
{
    private const int MaxListItems = 200;
    private const int MaxItemLength = 300;
    private const int MaxCount = 1_000_000;

    /// <summary>Lit le result.json produit par le script invité. Retourne false si le JSON est invalide.</summary>
    public static bool TryParse(string json, out BehaviorObservation? observation)
    {
        observation = null;
        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
                return false;

            string? error = null;
            if (root.TryGetProperty("error", out var errorElement) && errorElement.ValueKind == JsonValueKind.String)
                error = Truncate(errorElement.GetString() ?? string.Empty);

            observation = new BehaviorObservation(
                Bool(root, "executed"),
                Bool(root, "timedOut"),
                Strings(root, "spawnedProcesses"),
                Int(root, "filesCreatedCount"),
                Strings(root, "droppedExecutables"),
                Int(root, "canaryModified"),
                Strings(root, "runKeys"),
                Strings(root, "scheduledTasks"),
                Strings(root, "startupFiles"),
                Strings(root, "network"),
                error);
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    // PowerShell 5.1 écrit une liste d'un seul élément comme une simple chaîne : on accepte les deux formes.
    private static IReadOnlyList<string> Strings(JsonElement root, string name)
    {
        if (!root.TryGetProperty(name, out var element))
            return Array.Empty<string>();
        return element.ValueKind switch
        {
            JsonValueKind.Array => element.EnumerateArray()
                .Where(e => e.ValueKind == JsonValueKind.String)
                .Select(e => Truncate(e.GetString() ?? string.Empty))
                .Take(MaxListItems)
                .ToList(),
            JsonValueKind.String => new[] { Truncate(element.GetString() ?? string.Empty) },
            _ => Array.Empty<string>()
        };
    }

    private static int Int(JsonElement root, string name) =>
        root.TryGetProperty(name, out var element) && element.ValueKind == JsonValueKind.Number && element.TryGetInt32(out var value)
            ? Math.Clamp(value, 0, MaxCount)
            : 0;

    private static bool Bool(JsonElement root, string name) =>
        root.TryGetProperty(name, out var element) && element.ValueKind == JsonValueKind.True;

    private static string Truncate(string value) =>
        value.Length <= MaxItemLength ? value : value[..MaxItemLength];
}
