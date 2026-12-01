using System.Collections.Generic;
using System.Windows;
using System.Windows.Controls;

namespace KeySecurityAI;

public partial class IncidentsWindow : Window
{
    public IncidentsWindow()
    {
        InitializeComponent();

        IncidentsGrid.ItemsSource = new List<IncidentItem>
        {
            new IncidentItem
            {
                Name = "Activité suspecte",
                Severity = "Critique",
                Status = "En cours",
                Details = "Une activité inhabituelle a été signalée. Analyse nécessaire."
            },
            new IncidentItem
            {
                Name = "Connexion inhabituelle",
                Severity = "Moyenne",
                Status = "À examiner",
                Details = "Une tentative de connexion inhabituelle a été signalée."
            },
            new IncidentItem
            {
                Name = "Modification de fichier",
                Severity = "Moyenne",
                Status = "En cours",
                Details = "Une modification inhabituelle d'un fichier a été signalée."
            }
        };
    }

    private void IncidentsGrid_SelectionChanged(
        object sender,
        SelectionChangedEventArgs e)
    {
        if (IncidentsGrid.SelectedItem is IncidentItem incident)
        {
            IncidentDetails.Text =
                "Incident : " + incident.Name +
                "\nGravité : " + incident.Severity +
                "\nStatut : " + incident.Status +
                "\n\nExplication : " + incident.Details;
        }
    }
}

public class IncidentItem
{
    public string Name { get; set; } = "";
    public string Severity { get; set; } = "";
    public string Status { get; set; } = "";
    public string Details { get; set; } = "";
}