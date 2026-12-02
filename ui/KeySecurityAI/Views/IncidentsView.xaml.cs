using System.Collections.Generic;
using System.Windows;
using System.Windows.Controls;

namespace KeySecurityAI.Views;

public partial class IncidentsView : UserControl
{
    public IncidentsView()
    {
        InitializeComponent();

        IncidentsGrid.ItemsSource = new List<IncidentItem>
        {
            new IncidentItem
            {
                Name = "Activite suspecte",
                Severity = "Critique",
                Status = "En cours",
                Details = "Une activite inhabituelle a ete signalee. Une analyse est necessaire."
            },

            new IncidentItem
            {
                Name = "Connexion inhabituelle",
                Severity = "Moyenne",
                Status = "A examiner",
                Details = "Une tentative de connexion inhabituelle a ete signalee."
            },

            new IncidentItem
            {
                Name = "Modification de fichier",
                Severity = "Moyenne",
                Status = "En cours",
                Details = "Une modification inhabituelle d'un fichier a ete signalee."
            }
        };

        IncidentsGrid.SelectedIndex = 0;
    }

    private void IncidentsGrid_SelectionChanged(
        object sender,
        SelectionChangedEventArgs e)
    {
        if (IncidentsGrid.SelectedItem is IncidentItem incident)
        {
            IncidentDetails.Text =
                "Incident : " + incident.Name +
                "\nGravite : " + incident.Severity +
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