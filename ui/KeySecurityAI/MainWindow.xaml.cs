using System.Windows;

namespace KeySecurityAI
{
    public partial class MainWindow : Window
    {
        public MainWindow()
        {
            InitializeComponent();
        }

        private void TableauBord_Click(object sender, RoutedEventArgs e)
        {
            MessageBox.Show(
                "Vous etes deja sur le tableau de bord.",
                "KEYSECURITY AI"
            );
        }

        private void Alertes_Click(object sender, RoutedEventArgs e)
        {
            AlertsWindow alertsWindow = new AlertsWindow();
            alertsWindow.Owner = this;
            alertsWindow.ShowDialog();
        }

        private void Incidents_Click(object sender, RoutedEventArgs e)
        {
            IncidentsWindow incidentsWindow = new IncidentsWindow();
            incidentsWindow.Owner = this;
            incidentsWindow.ShowDialog();
        }

        private void CentreControle_Click(object sender, RoutedEventArgs e)
        {
            ControlCenterWindow controlWindow = new ControlCenterWindow();
            controlWindow.Owner = this;
            controlWindow.ShowDialog();
        }

        private void Historique_Click(object sender, RoutedEventArgs e)
        {
            HistoryWindow historyWindow = new HistoryWindow();
            historyWindow.Owner = this;
            historyWindow.ShowDialog();
        }

        private void Observabilite_Click(object sender, RoutedEventArgs e)
        {
            ObservabilityWindow observabilityWindow = new ObservabilityWindow();
            observabilityWindow.Owner = this;
            observabilityWindow.ShowDialog();
        }

        private void Parametres_Click(object sender, RoutedEventArgs e)
        {
            SettingsWindow settingsWindow = new SettingsWindow();
            settingsWindow.Owner = this;
            settingsWindow.ShowDialog();
        }
    }
}