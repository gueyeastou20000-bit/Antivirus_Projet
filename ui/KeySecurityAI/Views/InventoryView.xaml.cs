using System.Collections.ObjectModel;
using System.Windows;
using KeySecurityAI.Services;

namespace KeySecurityAI.Views;

public partial class InventoryView : System.Windows.Controls.UserControl
{
    private readonly SoftwareInventoryService _service = new();
    private readonly ObservableCollection<VulnerabilityRow> _rows = [];

    public InventoryView()
    {
        InitializeComponent();
        VulnerabilitiesGrid.ItemsSource = _rows;
        Loaded += async (_, _) => await ScanAsync();
    }

    private async void Scan_Click(object sender, RoutedEventArgs e) => await ScanAsync();

    private async Task ScanAsync()
    {
        DatabaseState.Text = "Analyse…";
        DatabaseState.Foreground = System.Windows.Media.Brushes.DeepSkyBlue;
        try
        {
            var result = await _service.ScanAsync();
            _rows.Clear();
            foreach (var software in result.Software)
            foreach (var cve in software.Vulnerabilities)
                _rows.Add(new VulnerabilityRow(software.Name, software.Version, cve.CveId, cve.Severity ?? "Inconnue", cve.Summary));

            SoftwareCount.Text = result.Software.Count.ToString();
            VulnerabilityCount.Text = _rows.Count.ToString();
            DatabaseState.Text = result.DatabaseAvailable ? "Disponible" : "Indisponible";
            DatabaseState.Foreground = result.DatabaseAvailable ? System.Windows.Media.Brushes.LightGreen : System.Windows.Media.Brushes.OrangeRed;
        }
        catch (Exception ex)
        {
            DatabaseState.Text = "Erreur";
            DatabaseState.Foreground = System.Windows.Media.Brushes.OrangeRed;
            MessageBox.Show($"L’audit n’a pas pu être terminé : {ex.Message}", "Audit", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private sealed record VulnerabilityRow(string Software, string Version, string CveId, string Severity, string Summary);
}
