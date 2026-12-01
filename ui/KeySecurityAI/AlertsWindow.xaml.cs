using System.Collections.Generic;
using System.Windows;

namespace KeySecurityAI;

public partial class AlertsWindow : Window
{
    public AlertsWindow()
    {
        InitializeComponent();
        ChargerAlertes();
    }

    private void ChargerAlertes()
    {
        AlertsGrid.ItemsSource = new List<AlertItem>
        {
            new AlertItem
            {
                Date = "01/12/2026",
                Event = "Activité suspecte détectée",
                Severity = "Élevée",
                Status = "En attente"
            },
            new AlertItem
            {
                Date = "01/12/2026",
                Event = "Tentative de connexion inhabituelle",
                Severity = "Moyenne",
                Status = "À examiner"
            },
            new AlertItem
            {
                Date = "01/12/2026",
                Event = "Modification inhabituelle d'un fichier",
                Severity = "Moyenne",
                Status = "À examiner"
            }
        };
    }

    private void Actualiser_Click(object sender, RoutedEventArgs e)
    {
        ChargerAlertes();

        MessageBox.Show(
            "La liste des alertes a été actualisée.",
            "Actualisation",
            MessageBoxButton.OK,
            MessageBoxImage.Information
        );
    }
}

public class AlertItem
{
    public string Date { get; set; } = "";
    public string Event { get; set; } = "";
    public string Severity { get; set; } = "";
    public string Status { get; set; } = "";
}