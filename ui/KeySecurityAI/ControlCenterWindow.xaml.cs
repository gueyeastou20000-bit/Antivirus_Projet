using System.Windows;

namespace KeySecurityAI;

public partial class ControlCenterWindow : Window
{
    public ControlCenterWindow()
    {
        InitializeComponent();
    }

    private void Autoriser_Click(object sender, RoutedEventArgs e)
    {
        MessageBox.Show(
            "Demande autorisée en mode démonstration. Aucune action réelle n'a été exécutée.",
            "Autorisation",
            MessageBoxButton.OK,
            MessageBoxImage.Information
        );
    }

    private void Refuser_Click(object sender, RoutedEventArgs e)
    {
        MessageBox.Show(
            "Demande refusée. Aucune action n'a été exécutée.",
            "Refus",
            MessageBoxButton.OK,
            MessageBoxImage.Warning
        );
    }
}