using KeySecurity.Contracts.Actions;
using KeySecurity.Contracts.Bus;
using KeySecurity.Contracts.Policy;
using KeySecurity.Core.Actions;
using KeySecurity.Core.Bus;
using KeySecurity.Core.Policy;
using KeySecurity.Agent;
using Serilog;

var builder = Host.CreateApplicationBuilder(args);

builder.Services.AddSerilog(cfg => cfg
    .WriteTo.File(@"C:\ProgramData\KeySecurity\logs\agent-.log", rollingInterval: RollingInterval.Day));

builder.Services.AddSingleton<IEventBus, InMemoryEventBus>();
builder.Services.AddSingleton<IPolicyEngine, PolicyEngine>();
builder.Services.AddSingleton<PolicyService>();
builder.Services.AddSingleton<IPolicyService>(sp => sp.GetRequiredService<PolicyService>());
builder.Services.AddSingleton<ActionExecutor>();
builder.Services.AddSingleton<IActionExecutor>(sp => sp.GetRequiredService<ActionExecutor>());

// ⚠️ C'EST ICI QUE ÇA SE JOUE : on ajoute AgentWorker, pas Worker
builder.Services.AddHostedService<AgentWorker>();

builder.Services.AddWindowsService(o => o.ServiceName = "KeySecurityAgent");

var host = builder.Build();
await host.RunAsync();
