using KeySecurity.Contracts.Bus;
using Serilog;

namespace KeySecurity.Agent;

public sealed class AgentWorker(IEventBus bus) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        Log.Information("KeySecurity Agent started");
        
        // Le service écoute le bus d'événements en permanence
        await foreach (var evt in bus.SubscribeAsync(new EventFilter(), stoppingToken))
        {
            Log.Debug("Event {Category}/{Type} from {Source}", evt.Category, evt.Type, evt.SourceModule);
        }
    }
}