namespace KeySecurityAI.Views;

public partial class SectionView : System.Windows.Controls.UserControl
{
    public SectionView(string label, string title, string description, string status)
    {
        InitializeComponent();
        SectionLabel.Text = label;
        SectionTitle.Text = title;
        SectionDescription.Text = description;
        SectionStatus.Text = status;
    }
}
