using Grpc.Core;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using KeySecurity.Contracts.Bus;
using KeySecurity.Contracts.Policy;
using KeySecurity.Core.Bus;
using KeySecurity.Core.Policy;
using KeySecurity.IPC;
using KeySecurity.IPC.Services;
using GrpcPolicyService = KeySecurity.IPC.PolicyService;

var builder = WebApplication.CreateBuilder(args);

// Configuration du serveur gRPC en HTTP/2
builder.WebHost.ConfigureKestrel(options =>
{
    options.ListenLocalhost(50051, listenOptions =>
    {
        listenOptions.Protocols = HttpProtocols.Http2;
    });
});

// Enregistrement des services gRPC
builder.Services.AddGrpc();

// Enregistrement du service de politique de sécurité
builder.Services.AddSingleton<IPolicyService, KeySecurity.Core.Policy.PolicyService>();

// Enregistrement du bus d'événements
builder.Services.AddSingleton<IEventBus, InMemoryEventBus>();

var app = builder.Build();

// Activation du service de politique
app.MapGrpcService<PolicyGrpcService>();

// Activation du service de gestion des événements
app.MapGrpcService<EventGrpcService>();

// Route d'accueil
app.MapGet("/", () => "Communication avec le service KEYSECURITY IPC.");

app.Run();

namespace KeySecurity.IPC.Services
{
    public class PolicyGrpcService(IPolicyService policyService)
        : GrpcPolicyService.PolicyServiceBase
    {
        public override async Task<PostureReply> GetPosture(
            Empty request,
            ServerCallContext context)
        {
            var posture = await policyService.GetPostureAsync(
                context.CancellationToken);

            return new PostureReply
            {
                ActiveThreats = posture.ActiveThreats,
                PendingActions = posture.PendingActions,
                LastScan = posture.LastScan.ToString("O")
            };
        }

        public override async Task StreamPendingActions(
            Empty request,
            IServerStreamWriter<PendingActionReply> responseStream,
            ServerCallContext context)
        {
            await foreach (var action in policyService.StreamPendingActionsAsync(
                context.CancellationToken))
            {
                await responseStream.WriteAsync(new PendingActionReply
                {
                    ActionId = action.ActionId.ToString(),
                    Kind = action.Kind,
                    Target = action.Target,
                    Justification = action.Justification
                });
            }
        }

        public override async Task<ConsentReply> RespondToPendingAction(
            ConsentRequest request,
            ServerCallContext context)
        {
            if (Guid.TryParse(request.ActionId, out var id))
            {
                await policyService.RespondToPendingActionAsync(
                    id,
                    request.Approved,
                    request.UserNote,
                    context.CancellationToken);

                return new ConsentReply { Success = true };
            }

            return new ConsentReply { Success = false };
        }
    }
}