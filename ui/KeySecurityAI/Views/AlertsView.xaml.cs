using System.Windows.Controls;
using System.Collections.Generic;
using System.Windows;
using KeySecurityAI.Services;

namespace KeySecurityAI.Views;

public partial class AlertsView : UserControl
{
    public AlertsView()
    {
        InitializeComponent();
        Loaded += async (_, _) => await ChargerAlertesAsync();
    }

    private async Task ChargerAlertesAsync()
    {
        var report = await new MachineAuditService().CollectAsync();
        var alerts = report.Findings.Select(f => new AlertItem
        {
            Date = report.CollectedAt.ToString("dd/MM/yyyy HH:mm:ss"),
            Event = $"{f.Title} — {f.Evidence}",
            Severity = f.Severity,
            Status = "À examiner"
        }).ToList();
        AlertsGrid.ItemsSource = alerts;
        TotalAlerts.Text = alerts.Count.ToString();
        HighAlerts.Text = alerts.Count(a => a.Severity.Contains("Crit", StringComparison.OrdinalIgnoreCase) || a.Severity.Contains("High", StringComparison.OrdinalIgnoreCase)).ToString();
        MediumAlerts.Text = alerts.Count(a => a.Severity.Contains("Moy", StringComparison.OrdinalIgnoreCase) || a.Severity.Contains("Medium", StringComparison.OrdinalIgnoreCase)).ToString();
    }

    private async void Actualiser_Click(object sender, RoutedEventArgs e)
    {
        await ChargerAlertesAsync();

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
