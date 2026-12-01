using KeySecurity.Contracts.Actions;
using KeySecurity.Contracts.Bus;
using KeySecurity.Contracts.Policy;
using KeySecurity.Core.Actions;
using KeySecurity.Core.Bus;
using KeySecurity.Core.Policy;
using KeySecurity.IPC.Services;
using Microsoft.AspNetCore.Builder; // Nécessaire pour WebApplication
using Microsoft.Extensions.Hosting;
using Serilog;

var builder = WebApplication.CreateBuilder(args);

// 1. Configuration de Serilog
builder.Host.UseSerilog((context, config) => config
    .WriteTo.File(@"C:\ProgramData\KeySecurity\logs\agent-.log", rollingInterval: RollingInterval.Day));

// 2. Injection des dépendances M1
builder.Services.AddSingleton<IEventBus, InMemoryEventBus>();
builder.Services.AddSingleton<IPolicyEngine, PolicyEngine>();
builder.Services.AddSingleton<PolicyService>();
builder.Services.AddSingleton<IPolicyService>(sp => sp.GetRequiredService<PolicyService>());
builder.Services.AddSingleton<ActionExecutor>();
builder.Services.AddSingleton<IActionExecutor>(sp => sp.GetRequiredService<ActionExecutor>());

// 3. Ajout du Worker et de gRPC
builder.Services.AddHostedService<KeySecurity.Agent.AgentWorker>(); // On précise le namespace complet
builder.Services.AddGrpc();

// 4. Configuration du service Windows (si lancé en tant que service)
builder.Host.UseWindowsService(options => 
{
    options.ServiceName = "KeySecurityAgent";
});

var app = builder.Build();

// 5. Configuration du serveur web pour gRPC (port local)
app.Urls.Add("http://localhost:50051");
app.MapGrpcService<PolicyGrpcService>();
app.MapGet("/", () => "Communication avec le service KEYSECURITY Agent.");

app.Run();