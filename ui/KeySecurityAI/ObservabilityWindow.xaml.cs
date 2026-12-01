using System.Windows;
using KeySecurityAI.Services;

namespace KeySecurityAI;

public partial class ObservabilityWindow : Window
{
    public ObservabilityWindow()
    {
        InitializeComponent();

        LogService.Write("INFO", "Interface", "Application en fonctionnement.");
        LogService.Write("WARNING", "Securite", "Avertissement de demonstration.");
        LogService.Write("ERROR", "Analyse", "Erreur de demonstration.");

        LoadLogs();
    }

    private void LoadLogs()
    {
        var logs = LogService.ReadAll();

        LogsGrid.ItemsSource = logs;
        LogsCount.Text = logs.Count.ToString();
    }
}