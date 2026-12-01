using System.Windows;
using KeySecurityAI.Services;

namespace KeySecurityAI;

public partial class NotificationsWindow : Window
{
    public NotificationsWindow()
    {
        InitializeComponent();
        LoadNotifications();
    }

    private void LoadNotifications()
    {
        NotificationsGrid.ItemsSource = NotificationService.GetAll();
        UnreadCount.Text = NotificationService.GetUnreadCount().ToString();
    }

    private void MarkRead_Click(object sender, RoutedEventArgs e)
    {
        NotificationService.MarkAllAsRead();
        LoadNotifications();

        MessageBox.Show(
            "Toutes les notifications ont ete marquees comme lues.",
            "Notifications",
            MessageBoxButton.OK,
            MessageBoxImage.Information
        );
    }

    private void Clear_Click(object sender, RoutedEventArgs e)
    {
        var result = MessageBox.Show(
            "Voulez-vous vraiment supprimer toutes les notifications ?",
            "Confirmation",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning
        );

        if (result == MessageBoxResult.Yes)
        {
            NotificationService.ClearAll();
            LoadNotifications();
        }
    }
}