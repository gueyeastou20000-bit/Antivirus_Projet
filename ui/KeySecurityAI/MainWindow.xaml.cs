using System.Windows;
using KeySecurityAI.Services;

namespace KeySecurityAI;

public partial class MainWindow : Window
{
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