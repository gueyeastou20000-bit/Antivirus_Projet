namespace KeySecurity.Sandbox;

public enum DetectedFormat { Unknown, Pe, Elf, Zip, Pdf, OfficeLegacy, Shortcut, Script }

/// <summary>Détection du format réel par signature (magic bytes), indépendante de l'extension.</summary>
public static class FileFormatDetector
{
    private static readonly HashSet<string> ScriptExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".bat", ".cmd", ".hta"
    };

    public static DetectedFormat Detect(ReadOnlySpan<byte> header, string fileName)
    {
        if (header.Length >= 2 && header[0] == 0x4D && header[1] == 0x5A)
            return DetectedFormat.Pe;
        if (header.Length >= 4 && header[0] == 0x7F && header[1] == 0x45 && header[2] == 0x4C && header[3] == 0x46)
            return DetectedFormat.Elf;
        if (header.Length >= 4 && header[0] == 0x50 && header[1] == 0x4B && header[2] == 0x03 && header[3] == 0x04)
            return DetectedFormat.Zip;
        if (header.Length >= 4 && header[0] == 0x25 && header[1] == 0x50 && header[2] == 0x44 && header[3] == 0x46)
            return DetectedFormat.Pdf;
        if (header.Length >= 4 && header[0] == 0xD0 && header[1] == 0xCF && header[2] == 0x11 && header[3] == 0xE0)
            return DetectedFormat.OfficeLegacy;
        if (header.Length >= 8 && header[0] == 0x4C && header[1] == 0 && header[2] == 0 && header[3] == 0
            && header[4] == 0x01 && header[5] == 0x14 && header[6] == 0x02 && header[7] == 0)
            return DetectedFormat.Shortcut;
        if (header.Length >= 2 && header[0] == 0x23 && header[1] == 0x21)
            return DetectedFormat.Script;
        if (ScriptExtensions.Contains(Path.GetExtension(fileName)))
            return DetectedFormat.Script;
        return DetectedFormat.Unknown;
    }
}
