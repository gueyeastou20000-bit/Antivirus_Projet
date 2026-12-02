using System.Windows.Controls;
using System.Windows;
using System.Windows.Media;
using KeySecurityAI.Services;

namespace KeySecurityAI.Views;

public partial class ControlCenterView : UserControl
{
    public ControlCenterView()
    {
        InitializeComponent();
    }

    private void Autoriser_Click(object sender, RoutedEventArgs e)
    {
        LogService.Write(
            "INFO",
            "Centre de controle",
            "Demande d'analyse autorisee en mode demonstration."
        );

        MessageBox.Show(
            "Demande autorisee en mode demonstration. Aucune action reelle n'a ete executee.",
            "Autorisation",
            MessageBoxButton.OK,
            MessageBoxImage.Information
        );

        DecisionStatus.Text = "DECISION : AUTORISEE";
        DecisionStatus.Foreground = Brushes.LightGreen;

        AutoriserButton.IsEnabled = false;
        RefuserButton.IsEnabled = false;
    }

    private void Refuser_Click(object sender, RoutedEventArgs e)
    {
        LogService.Write(
            "WARNING",
            "Centre de controle",
            "Demande d'analyse refusee par l'utilisateur."
        );

        MessageBox.Show(
            "Demande refusee. Aucune action n'a ete executee.",
            "Refus",
            MessageBoxButton.OK,
            MessageBoxImage.Warning
        );

        DecisionStatus.Text = "DECISION : REFUSEE";
        DecisionStatus.Foreground = Brushes.IndianRed;

        AutoriserButton.IsEnabled = false;
        RefuserButton.IsEnabled = false;
    }
}