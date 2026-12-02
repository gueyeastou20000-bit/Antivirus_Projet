using System.Text.Json;

namespace KeySecurityAI.Services;

public enum AppMode
{
    RealMachine,
    Demo
}

public sealed class AppModeService
{
    private static readonly Lazy<AppModeService> Lazy = new(() => new AppModeService());
    public static AppModeService Instance => Lazy.Value;

    private readonly string _settingsPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "KeySecurityAI", "app-mode.json");

    public AppMode CurrentMode { get; private set; } = AppMode.RealMachine;
    public bool IsDemo => CurrentMode == AppMode.Demo;

    private AppModeService() => Load();

    public void SetMode(AppMode mode)
    {
        CurrentMode = mode;
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_settingsPath)!);
            File.WriteAllText(_settingsPath, JsonSerializer.Serialize(new ModeSettings(mode)));
        }
        catch { /* Le mode courant reste utilisable même si la persistance est indisponible. */ }
    }

    private void Load()
    {
        try
        {
            if (File.Exists(_settingsPath))
            {
                var settings = JsonSerializer.Deserialize<ModeSettings>(File.ReadAllText(_settingsPath));
                if (settings is not null) CurrentMode = settings.Mode;
            }
        }
        catch { CurrentMode = AppMode.RealMachine; }
    }

    private sealed record ModeSettings(AppMode Mode);
}
