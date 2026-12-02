using System;
using System.Collections.Generic;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Media;
using KeySecurityAI.Services;
using KeySecurity.IPC;

using EventRequest = KeySecurity.IPC.Events.SecurityEventRequest;

namespace KeySecurityAI;

public partial class MainWindow : Window
{
    private GrpcClientService? _grpcClient;
    private CancellationTokenSource? _eventsCancellation;
    private Task? _eventsTask;

    private readonly List<string> _recentEvents = new();

    public MainWindow()
    {
        InitializeComponent();

        LogService.Write(
            "INFO",
            "Application",
            "KEYSECURITY AI a demarre."
        );

        NotificationService.InitializeDemoNotificationsIfNeeded();
        UpdateNotificationCount();

        Loaded += MainWindow_Loaded;
        Closed += MainWindow_Closed;
    }

    private async void MainWindow_Loaded(object sender, RoutedEventArgs e)
    {
        try
        {
            _grpcClient = new GrpcClientService();

            PostureReply posture = await _grpcClient.GetPostureAsync();

            ConnectionStatusText.Text = "Serveur IPC connecte";
            ConnectionStatusText.Foreground = Brushes.LightGreen;

            ProtectionStatusText.Text = "Serveur IPC accessible";
            ProtectionStatusText.Foreground = Brushes.LightGreen;

            ProtectionDescriptionText.Text =
                "La communication avec le serveur IPC fonctionne.";

            ActiveThreatsText.Text =
                posture.ActiveThreats.ToString();

            PendingActionsText.Text =
                posture.PendingActions.ToString();

            if (DateTimeOffset.TryParse(
                    posture.LastScan,
                    out DateTimeOffset lastScan) &&
                lastScan > DateTimeOffset.MinValue)
            {
                LastScanText.Text =
                    lastScan.ToLocalTime().ToString("dd/MM/yyyy HH:mm");
            }
            else
            {
                LastScanText.Text = "Non disponible";
            }

            RecentActivityText.Text =
                "Connexion reussie avec le serveur IPC.\n" +
                "En attente des evenements de securite.";

            LogService.Write(
                "INFO",
                "IPC",
                $"Connexion reussie. Menaces : {posture.ActiveThreats}. Actions en attente : {posture.PendingActions}."
            );

            // Démarrer la réception des événements
            _eventsCancellation = new CancellationTokenSource();

            _eventsTask = ListenForEventsAsync(
                _eventsCancellation.Token
            );
        }
        catch (Exception ex)
        {
            ConnectionStatusText.Text = "Non connecte";
            ConnectionStatusText.Foreground = Brushes.OrangeRed;

            ProtectionStatusText.Text = "Mode demonstration";

            ProtectionDescriptionText.Text =
                "Le serveur IPC n'est pas accessible pour le moment.";

            ActiveThreatsText.Text = "--";
            PendingActionsText.Text = "--";
            LastScanText.Text = "Non disponible";

            RecentActivityText.Text =
                "Impossible de joindre le serveur IPC : " + ex.Message;

            LogService.Write(
                "WARNING",
                "IPC",
                "Connexion impossible : " + ex.Message
            );
        }
    }

    // Réception continue des événements
    private async Task ListenForEventsAsync(
        CancellationToken cancellationToken)
    {
        try
        {
            if (_grpcClient == null)
                return;

            await foreach (EventRequest evt in
                _grpcClient.StreamEventsAsync(cancellationToken))
            {
                await Dispatcher.InvokeAsync(() =>
                {
                    DisplayEvent(evt);
                });
            }
        }
        catch (OperationCanceledException)
            when (cancellationToken.IsCancellationRequested)
        {
            // Arrêt normal de la réception
        }
        catch (Exception ex)
        {
            if (!cancellationToken.IsCancellationRequested)
            {
                await Dispatcher.InvokeAsync(() =>
                {
                    ConnectionStatusText.Text =
                        "Flux d'evenements interrompu";

                    ConnectionStatusText.Foreground =
                        Brushes.OrangeRed;

                    LogService.Write(
                        "WARNING",
                        "Evenements",
                        "Erreur de reception : " + ex.Message
                    );
                });
            }
        }
    }

    // Afficher un événement dans le tableau de bord
    private void DisplayEvent(EventRequest evt)
    {
        string severity = GetSeverityName(evt.Severity);

        string category = GetCategoryName(evt.Category);

        string activity =
            $"[{DateTime.Now:HH:mm:ss}] " +
            $"{severity} | {category} | " +
            $"{evt.SourceModule} | {evt.ProcessName}";

        _recentEvents.Insert(0, activity);

        // Conserver uniquement les 10 derniers événements affichés
        if (_recentEvents.Count > 10)
        {
            _recentEvents.RemoveAt(_recentEvents.Count - 1);
        }

        StringBuilder builder = new();

        foreach (string item in _recentEvents)
        {
            builder.AppendLine(item);
        }

        RecentActivityText.Text = builder.ToString();

        LogService.Write(
            "INFO",
            "Evenement",
            activity
        );
    }

    private static string GetSeverityName(int severity)
    {
        return severity switch
        {
            0 => "Information",
            1 => "Faible",
            2 => "Moyenne",
            3 => "Elevee",
            4 => "Critique",
            _ => "Inconnue"
        };
    }

    private static string GetCategoryName(int category)
    {
        return category switch
        {
            0 => "Processus",
            1 => "Fichier",
            2 => "Reseau",
            3 => "Telechargement",
            4 => "Authentification",
            5 => "Registre",
            6 => "Systeme",
            7 => "Utilisateur",
            _ => "Autre"
        };
    }

    private void MainWindow_Closed(object? sender, EventArgs e)
    {
        // Arrêter proprement la réception des événements
        _eventsCancellation?.Cancel();

        _grpcClient?.Dispose();

        _eventsCancellation?.Dispose();
    }

    private void UpdateNotificationCount()
    {
        NotificationCount.Text =
            NotificationService.GetUnreadCount().ToString();
    }

    private void TableauBord_Click(object sender, RoutedEventArgs e)
    {
        MessageBox.Show(
            "Vous etes deja sur le tableau de bord.",
            "KEYSECURITY AI"
        );
    }

    private void Notifications_Click(object sender, RoutedEventArgs e)
    {
        NotificationsWindow window = new NotificationsWindow
        {
            Owner = this
        };

        window.ShowDialog();
        UpdateNotificationCount();
    }

    private void Alertes_Click(object sender, RoutedEventArgs e)
    {
        AlertsWindow window = new AlertsWindow { Owner = this };
        window.ShowDialog();
    }

    private void Incidents_Click(object sender, RoutedEventArgs e)
    {
        IncidentsWindow window = new IncidentsWindow { Owner = this };
        window.ShowDialog();
    }

    private void CentreControle_Click(object sender, RoutedEventArgs e)
    {
        ControlCenterWindow window = new ControlCenterWindow { Owner = this };
        window.ShowDialog();
    }

    private void Historique_Click(object sender, RoutedEventArgs e)
    {
        HistoryWindow window = new HistoryWindow { Owner = this };
        window.ShowDialog();
    }

    private void Observabilite_Click(object sender, RoutedEventArgs e)
    {
        ObservabilityWindow window = new ObservabilityWindow { Owner = this };
        window.ShowDialog();
    }

    private void Parametres_Click(object sender, RoutedEventArgs e)
    {
        SettingsWindow window = new SettingsWindow { Owner = this };
        window.ShowDialog();
    }
}