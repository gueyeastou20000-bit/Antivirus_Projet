using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using KeySecurityAI.Services;

namespace KeySecurityAI.Views;

public partial class DashboardView : UserControl
{
    private readonly MachineAuditService _audit = new();
    private readonly DispatcherTimer _timer;
    private IReadOnlyList<ProcessSnapshot> _processes = [];
    private IReadOnlyList<NetworkSnapshot> _network = [];
    private bool _scanInProgress;

    public DashboardView()
    {
        InitializeComponent();
        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(20) };
        _timer.Tick += async (_, _) => await RefreshAsync();
        Loaded += Dashboard_Loaded;
        Unloaded += Dashboard_Unloaded;
    }

    private async void Dashboard_Loaded(object sender, RoutedEventArgs e)
    {
        _timer.Start();
        await RefreshAsync();
    }

    private void Dashboard_Unloaded(object sender, RoutedEventArgs e) => _timer.Stop();

    private async void Refresh_Click(object sender, RoutedEventArgs e) => await RefreshAsync();

    private async Task RefreshAsync()
    {
        if (_scanInProgress) return;
        _scanInProgress = true;
        StatusText.Text = "Analyse locale en cours… lecture seule des processus et connexions TCP.";
        try
        {
            var report = await _audit.CollectAsync();
            _processes = report.Processes;
            _network = report.NetworkConnections;
            ProcessCount.Text = _processes.Count.ToString();
            NetworkCount.Text = _network.Count.ToString();
            ExposedCount.Text = _network.Count(x => x.IsExternallyReachable).ToString();
            FindingCount.Text = report.Findings.Count.ToString();
            FindingsGrid.ItemsSource = report.Findings;
            ApplyFilters();
            StatusText.Text = $"Dernier audit : {report.CollectedAt:dd/MM/yyyy HH:mm:ss} · machine {report.HostName} · actualisation automatique toutes les 20 secondes.";
            LogService.Write("INFO", "MachineAudit", $"Audit réel terminé : {_processes.Count} processus, {_network.Count} connexions TCP, {report.Findings.Count} points à examiner.");
        }
        catch (OperationCanceledException)
        {
            StatusText.Text = "Audit interrompu.";
        }
        catch (Exception ex)
        {
            StatusText.Text = $"Échec de l’audit local : {ex.Message}";
            LogService.Write("ERROR", "MachineAudit", ex.Message);
        }
        finally
        {
            _scanInProgress = false;
        }
    }

    private void ProcessFilter_TextChanged(object sender, TextChangedEventArgs e) => ApplyFilters();
    private void NetworkFilter_TextChanged(object sender, TextChangedEventArgs e) => ApplyFilters();

    private void ApplyFilters()
    {
        var processTerm = ProcessFilter?.Text?.Trim() ?? string.Empty;
        var networkTerm = NetworkFilter?.Text?.Trim() ?? string.Empty;
        ProcessesGrid.ItemsSource = _processes.Where(p => Contains(p.Name, processTerm) || Contains(p.Path, processTerm) || p.ProcessId.ToString().Contains(processTerm, StringComparison.OrdinalIgnoreCase)).ToArray();
        NetworkGrid.ItemsSource = _network.Where(n => Contains(n.LocalEndpoint, networkTerm) || Contains(n.RemoteEndpoint, networkTerm) || Contains(n.State, networkTerm) || Contains(n.ProcessName, networkTerm) || n.ProcessId.ToString().Contains(networkTerm, StringComparison.OrdinalIgnoreCase)).ToArray();
    }

    private static bool Contains(string? value, string term) => string.IsNullOrWhiteSpace(term) || (value?.Contains(term, StringComparison.OrdinalIgnoreCase) ?? false);
}
