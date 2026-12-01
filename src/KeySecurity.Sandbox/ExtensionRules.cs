namespace KeySecurity.Sandbox;

/// <summary>Règles sur les noms de fichiers : doubles extensions et extension qui ment sur le contenu.</summary>
public static class ExtensionRules
{
    public static readonly HashSet<string> ExecutableExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".scr", ".com", ".pif", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
        ".js", ".jse", ".wsf", ".hta", ".msi", ".jar", ".lnk"
    };

    private static readonly HashSet<string> HarmlessLookingExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".rtf",
        ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".mp3", ".mp4", ".avi"
    };

    public static bool IsExecutableName(string fileName) =>
        ExecutableExtensions.Contains(Path.GetExtension(fileName));

    /// <summary>Vrai pour "facture.pdf.exe" : une extension inoffensive suivie d'une extension exécutable.</summary>
    public static bool HasDoubleExtension(string fileName)
    {
        var last = Path.GetExtension(fileName);
        if (!ExecutableExtensions.Contains(last))
            return false;
        var previous = Path.GetExtension(Path.GetFileNameWithoutExtension(fileName));
        return HarmlessLookingExtensions.Contains(previous);
    }

    /// <summary>Vrai si le contenu est exécutable (PE, ELF, raccourci) mais que le nom annonce un document ou une image.</summary>
    public static bool IsExtensionMismatch(DetectedFormat format, string fileName)
    {
        if (format is not (DetectedFormat.Pe or DetectedFormat.Elf or DetectedFormat.Shortcut))
            return false;
        return HarmlessLookingExtensions.Contains(Path.GetExtension(fileName));
    }
}
