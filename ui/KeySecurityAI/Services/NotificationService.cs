using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;

namespace KeySecurityAI.Services;

public class NotificationItem
{
    public string Time { get; set; } = "";
    public string Level { get; set; } = "";
    public string Title { get; set; } = "";
    public string Message { get; set; } = "";
    public bool IsRead { get; set; }
}

public static class NotificationService
{
    private static readonly string DataDirectory =
        Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "KEYSECURITY AI"
        );

    private static readonly string StorageFile =
        Path.Combine(DataDirectory, "notifications.json");

    private static readonly List<NotificationItem> Notifications = new();

    static NotificationService()
    {
        LoadNotifications();
    }

    private static void LoadNotifications()
    {
        try
        {
            if (!File.Exists(StorageFile))
                return;

            string json = File.ReadAllText(StorageFile);

            var saved = JsonSerializer.Deserialize<List<NotificationItem>>(json);

            if (saved != null)
            {
                Notifications.Clear();
                Notifications.AddRange(saved);
            }
        }
        catch (JsonException)
        {
            Notifications.Clear();
        }
        catch (IOException)
        {
            Notifications.Clear();
        }
        catch (UnauthorizedAccessException)
        {
            Notifications.Clear();
        }
    }

    private static void SaveNotifications()
    {
        try
        {
            Directory.CreateDirectory(DataDirectory);

            string json = JsonSerializer.Serialize(
                Notifications,
                new JsonSerializerOptions { WriteIndented = true }
            );

            File.WriteAllText(StorageFile, json);
        }
        catch (IOException)
        {
            LogService.Write("ERROR", "Notifications",
                "Impossible de sauvegarder les notifications.");
        }
        catch (UnauthorizedAccessException)
        {
            LogService.Write("ERROR", "Notifications",
                "Acces refuse lors de la sauvegarde des notifications.");
        }
    }

    public static void InitializeDemoNotificationsIfNeeded()
    {
        // Les exemples ne sont ajoutés qu'au premier lancement.
        if (File.Exists(StorageFile) || Notifications.Count > 0)
            return;

        Add(
            "INFO",
            "Application demarree",
            "KEYSECURITY AI a ete lance."
        );

        Add(
            "WARNING",
            "Alerte de demonstration",
            "Une activite suspecte fictive a ete signalee."
        );
    }

    public static void Add(string level, string title, string message)
    {
        Notifications.Insert(0, new NotificationItem
        {
            Time = DateTime.Now.ToString("dd/MM/yyyy HH:mm:ss"),
            Level = level,
            Title = title,
            Message = message,
            IsRead = false
        });

        SaveNotifications();

        LogService.Write(level, "Notifications", $"{title} - {message}");
    }

    public static List<NotificationItem> GetAll()
    {
        return Notifications.ToList();
    }

    public static int GetUnreadCount()
    {
        return Notifications.Count(n => !n.IsRead);
    }

    public static void MarkAllAsRead()
    {
        foreach (var notification in Notifications)
            notification.IsRead = true;

        SaveNotifications();
    }

    public static void ClearAll()
    {
        Notifications.Clear();
        SaveNotifications();
    }
}