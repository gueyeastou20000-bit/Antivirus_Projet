using System.Windows;
using System.Windows.Controls;
using System.Collections.Generic;
using KeySecurityAI.Services;
using KeySecurityAI.Views;
namespace KeySecurityAI;
public partial class MainWindow : Window
{
    private readonly Dictionary<string, UserControl> _viewCache = new(StringComparer.OrdinalIgnoreCase);

    public MainWindow()
    {
        InitializeComponent();
        LogService.Write("INFO", "Application", "KEYSECURITY AI a démarré avec navigation par vues.");
        NotificationService.InitializeDemoNotificationsIfNeeded();
        ShowDashboard();
    }
    private void ShowDashboard() => Navigate("dashboard", () => new DashboardView());
    private void Dashboard_Click(object sender, RoutedEventArgs e) => ShowDashboard();
    private void Inventory_Click(object sender, RoutedEventArgs e) => Navigate("inventory", () => new InventoryView());
    private void Notifications_Click(object sender, RoutedEventArgs e) => Navigate("notifications", () => new NotificationsView());
    private void Alerts_Click(object sender, RoutedEventArgs e) => Navigate("alerts", () => new AlertsView());
    private void Incidents_Click(object sender, RoutedEventArgs e) => Navigate("incidents", () => new IncidentsView());
    private void ControlCenter_Click(object sender, RoutedEventArgs e) => Navigate("control", () => new ControlCenterView());
    private void History_Click(object sender, RoutedEventArgs e) => Navigate("history", () => new HistoryView());
    private void Observability_Click(object sender, RoutedEventArgs e) => Navigate("observability", () => new ObservabilityView());
    private void Settings_Click(object sender, RoutedEventArgs e) => Navigate("settings", () => new SettingsView());

    private void Navigate(string key, Func<UserControl> factory)
    {
        if (!_viewCache.TryGetValue(key, out var view))
        {
            view = factory();
            _viewCache[key] = view;
        }
        MainContent.Content = view;
    }
}
