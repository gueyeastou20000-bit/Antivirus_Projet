using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace KeySecurityAI.Services;

public static class LogService
{
    private static readonly string LogDirectory =
        Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "KEYSECURITY AI",
            "Logs"
        );

    private static readonly string LogFile =
        Path.Combine(LogDirectory, "application.log");

    public static void Write(string level, string module, string message)
    {
        try
        {
            Directory.CreateDirectory(LogDirectory);

            string entry =
                $"{DateTime.Now:yyyy-MM-dd HH:mm:ss} | {level} | {module} | {message}";

            File.AppendAllText(LogFile, entry + Environment.NewLine);
        }
        catch (IOException)
        {
            // Ignore les erreurs d'ecriture.
        }
        catch (UnauthorizedAccessException)
        {
            // Ignore les problemes d'acces.
        }
    }

    public static List<LogEntry> ReadAll()
    {
        var logs = new List<LogEntry>();

        try
        {
            if (!File.Exists(LogFile))
                return logs;

            foreach (string line in File.ReadAllLines(LogFile).Reverse())
            {
                string[] parts = line.Split(
                    new[] { " | " },
                    4,
                    StringSplitOptions.None
                );

                if (parts.Length == 4)
                {
                    logs.Add(new LogEntry
                    {
                        Time = parts[0],
                        Level = parts[1],
                        Module = parts[2],
                        Message = parts[3]
                    });
                }
            }
        }
        catch (IOException)
        {
            // Lecture impossible.
        }
        catch (UnauthorizedAccessException)
        {
            // Acces refuse.
        }

        return logs;
    }
}

public class LogEntry
{
    public string Time { get; set; } = "";
    public string Level { get; set; } = "";
    public string Module { get; set; } = "";
    public string Message { get; set; } = "";
}