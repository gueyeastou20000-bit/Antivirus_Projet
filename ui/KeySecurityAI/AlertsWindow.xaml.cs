using System;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using Grpc.Core;
using KeySecurity.IPC.Events;
using KeySecurityAI.Services;

namespace KeySecurityAI;

public partial class AlertsWindow : Window
{
    private readonly GrpcClientService _grpcService;
    private readonly ObservableCollection<AlertItem> _alerts = new();

    private CancellationTokenSource? _streamCancellation;
    private bool _isListening;

    public AlertsWindow()
    {
        InitializeComponent();

        _grpcService = new GrpcClientService();
        AlertsGrid.ItemsSource = _alerts;

        Loaded += AlertsWindow_Loaded;
        Closed += AlertsWindow_Closed;
    }

    private void AlertsWindow_Loaded(object sender, RoutedEventArgs e)
    {
        DemarrerEcoute();
    }

    private void AlertsWindow_Closed(object? sender, EventArgs e)
    {
        _streamCancellation?.Cancel();
        _streamCancellation?.Dispose();
        _grpcService.Dispose();
    }

    private void DemarrerEcoute()
    {
        if (_isListening)
            return;

        _isListening = true;
        _streamCancellation = new CancellationTokenSource();

        ConnectionStatus.Text = "CONNEXION AUX ÉVÉNEMENTS...";
        ConnectionStatus.Foreground =
            System.Windows.Media.Brushes.Orange;

        _ = EcouterEvenementsAsync(_streamCancellation.Token);
    }

    private async Task EcouterEvenementsAsync(
        CancellationToken cancellationToken)
    {
        try
        {
            await foreach (var securityEvent in
                _grpcService.StreamEventsAsync(cancellationToken))
            {
                await Dispatcher.InvokeAsync(() =>
                {
                    AjouterAlerte(securityEvent);
                });
            }

            if (!cancellationToken.IsCancellationRequested)
            {
                await Dispatcher.InvokeAsync(() =>
                {
                    ConnectionStatus.Text = "FLUX TERMINÉ";
                    ConnectionStatus.Foreground =
                        System.Windows.Media.Brushes.Orange;
                });
            }
        }
        catch (OperationCanceledException)
        {
            // Arrêt normal du flux.
        }
        catch (RpcException ex)
        {
            if (!cancellationToken.IsCancellationRequested)
            {
                await Dispatcher.InvokeAsync(() =>
                {
                    ConnectionStatus.Text = "IPC DÉCONNECTÉ";
                    ConnectionStatus.Foreground =
                        System.Windows.Media.Brushes.OrangeRed;

                    MessageBox.Show(
                        "Impossible de recevoir les événements du serveur IPC.\n\n" +
                        ex.Status.Detail,
                        "Connexion IPC",
                        MessageBoxButton.OK,
                        MessageBoxImage.Warning);
                });
            }
        }
        catch (Exception ex)
        {
            if (!cancellationToken.IsCancellationRequested)
            {
                await Dispatcher.InvokeAsync(() =>
                {
                    ConnectionStatus.Text = "ERREUR DE RÉCEPTION";
                    ConnectionStatus.Foreground =
                        System.Windows.Media.Brushes.OrangeRed;

                    MessageBox.Show(
                        ex.Message,
                        "Erreur",
                        MessageBoxButton.OK,
                        MessageBoxImage.Error);
                });
            }
        }
        finally
        {
            _isListening = false;
        }
    }

    private void AjouterAlerte(SecurityEventRequest securityEvent)
    {
        // Ignorer les événements purement informatifs.
        if (securityEvent.Severity <= 0)
            return;

        string description = securityEvent.ProcessName;

        if (securityEvent.Metadata.TryGetValue(
                "description", out string metadataDescription)
            && !string.IsNullOrWhiteSpace(metadataDescription))
        {
            description = metadataDescription;
        }

        if (string.IsNullOrWhiteSpace(description))
            description = securityEvent.SourceModule;

        if (string.IsNullOrWhiteSpace(description))
            description = "Événement de sécurité détecté";

        string severity = securityEvent.Severity switch
        {
            1 => "Faible",
            2 => "Moyenne",
            3 => "Élevée",
            >= 4 => "Critique",
            _ => "Inconnue"
        };

        DateTime date;

        bool dateValide = DateTime.TryParse(
            securityEvent.Timestamp,
            CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal |
            DateTimeStyles.AdjustToUniversal,
            out date);

        if (dateValide)
        {
            date = date.ToLocalTime();
        }
        else
        {
            date = DateTime.Now;
        }

        // Éviter les doublons.
        if (!string.IsNullOrWhiteSpace(securityEvent.Id))
        {
            foreach (var existing in _alerts)
            {
                if (existing.Id == securityEvent.Id)
                    return;
            }
        }

        _alerts.Insert(0, new AlertItem
        {
            Id = securityEvent.Id,
            Date = date.ToString("dd/MM/yyyy HH:mm:ss"),
            Event = description,
            Severity = severity,
            Status = "Nouvelle",
            Process = securityEvent.ProcessName,
            ProcessId = securityEvent.ProcessId.ToString()
        });

        ActualiserStatistiques();

        ConnectionStatus.Text = "RÉCEPTION EN TEMPS RÉEL";
        ConnectionStatus.Foreground =
            System.Windows.Media.Brushes.LightGreen;
    }

    private void ActualiserStatistiques()
    {
        TotalAlertsText.Text = _alerts.Count.ToString();

        HighAlertsText.Text = _alerts.Count(
            a => a.Severity == "Élevée" ||
                 a.Severity == "Critique").ToString();

        MediumAlertsText.Text = _alerts.Count(
            a => a.Severity == "Moyenne").ToString();
    }

    private void Actualiser_Click(object sender, RoutedEventArgs e)
    {
        if (!_isListening)
        {
            DemarrerEcoute();
        }
        else
        {
            MessageBox.Show(
                "Le flux d'événements est déjà actif.\n" +
                "Les nouvelles alertes apparaîtront automatiquement.",
                "Actualisation",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
        }
    }
}

public class AlertItem
{
    public string Id { get; set; } = "";
    public string Date { get; set; } = "";
    public string Event { get; set; } = "";
    public string Severity { get; set; } = "";
    public string Status { get; set; } = "";
    public string Process { get; set; } = "";
    public string ProcessId { get; set; } = "";
}