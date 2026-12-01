using System.Collections.Generic;
using System.Windows;

namespace KeySecurityAI;

public partial class ObservabilityWindow : Window
{
    public ObservabilityWindow()
    {
        InitializeComponent();

        LogsGrid.ItemsSource = new List<LogItem>
        {
            new LogItem
            {
                Time = "08:30:00",
                Level = "INFO",
                Module = "Interface",
                Message = "Application démarrée."
            },
            new LogItem
            {
                Time = "08:45:00",
                Level = "WARNING",
                Module = "Détection",
                Message = "Activité suspecte signalée."
            },
            new LogItem
            {
                Time = "09:00:00",
                Level = "ERROR",
                Module = "Analyse",
                Message = "Module non connecté."
            }
        };

        LogsCount.Text = "3";
    }
}

public class LogItem
{
    public string Time { get; set; } = "";
    public string Level { get; set; } = "";
    public string Module { get; set; } = "";
    public string Message { get; set; } = "";
}