using System.Windows.Controls;
using System.Windows;
using KeySecurityAI.Services;

namespace KeySecurityAI.Views;

public partial class ObservabilityView : UserControl
{
    public ObservabilityView()
    {
        InitializeComponent();
        LoadLogs();
    }

    private void LoadLogs()
    {
        var logs = LogService.ReadAll();

        LogsGrid.ItemsSource = logs;
        LogsCount.Text = logs.Count.ToString();
    }
}