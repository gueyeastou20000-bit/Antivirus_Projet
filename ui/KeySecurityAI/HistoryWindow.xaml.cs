using System.Collections.Generic;
using System.Windows;

namespace KeySecurityAI;

public partial class HistoryWindow : Window
{
    public HistoryWindow()
    {
        InitializeComponent();

        HistoryGrid.ItemsSource = new List<HistoryItem>
        {
            new HistoryItem
            {
                Date = "01/12/2026 08:30",
                Event = "Ouverture de l'application",
                User = "Utilisateur",
                Result = "Réussi"
            },
            new HistoryItem
            {
                Date = "01/12/2026 08:45",
                Event = "Alerte de sécurité enregistrée",
                User = "KEYSECURITY AI",
                Result = "En attente"
            },
            new HistoryItem
            {
                Date = "01/12/2026 09:00",
                Event = "Demande d'autorisation",
                User = "Utilisateur",
                Result = "En attente"
            }
        };
    }
}

public class HistoryItem
{
    public string Date { get; set; } = "";
    public string Event { get; set; } = "";
    public string User { get; set; } = "";
    public string Result { get; set; } = "";
}