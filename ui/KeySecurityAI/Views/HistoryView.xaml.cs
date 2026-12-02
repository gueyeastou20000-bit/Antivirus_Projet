using System.Windows.Controls;
using System.Collections.Generic;
using System.Linq;
using System.Windows;
using KeySecurityAI.Services;

namespace KeySecurityAI.Views;

public partial class HistoryView : UserControl
{
    public HistoryView()
    {
        InitializeComponent();
        LoadHistory();
    }

    private void LoadHistory()
    {
        List<HistoryItem> history = LogService.ReadAll()
            .Select(log => new HistoryItem
            {
                Date = log.Time,
                Event = log.Message,
                User = log.Module,
                Result = log.Level
            })
            .ToList();

        HistoryGrid.ItemsSource = history;
    }
}

public class HistoryItem
{
    public string Date { get; set; } = "";
    public string Event { get; set; } = "";
    public string User { get; set; } = "";
    public string Result { get; set; } = "";
}