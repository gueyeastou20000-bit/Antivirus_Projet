using KeySecurity.IPC.Services;
using Grpc.Core;
using KeySecurity.Contracts.Policy;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddGrpc();

var app = builder.Build();

app.MapGrpcService<PolicyGrpcService>();
app.MapGet("/", () => "Communication avec le service KEYSECURITY IPC.");

app.Run();

// ⚠️ On utilise le namespace classique avec accolades pour ne pas gêner le code au-dessus
namespace KeySecurity.IPC.Services
{
    public class PolicyGrpcService(IPolicyService policyService) : PolicyService.PolicyServiceBase
    {
        public override async Task<PostureReply> GetPosture(Empty request, ServerCallContext context)
        {
            var posture = await policyService.GetPostureAsync(context.CancellationToken);
            return new PostureReply
            {
                ActiveThreats = posture.ActiveThreats,
                PendingActions = posture.PendingActions,
                LastScan = posture.LastScan.ToString("O")
            };
        }

        public override async Task StreamPendingActions(Empty request, IServerStreamWriter<PendingActionReply> responseStream, ServerCallContext context)
        {
            await foreach (var action in policyService.StreamPendingActionsAsync(context.CancellationToken))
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

        public override async Task<ConsentReply> RespondToPendingAction(ConsentRequest request, ServerCallContext context)
        {
            if (Guid.TryParse(request.ActionId, out var id))
            {
                await policyService.RespondToPendingActionAsync(id, request.Approved, request.UserNote, context.CancellationToken);
                return new ConsentReply { Success = true };
            }
            return new ConsentReply { Success = false };
        }
    }
}