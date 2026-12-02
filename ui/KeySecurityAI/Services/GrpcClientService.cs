using Grpc.Net.Client;
using KeySecurity.IPC;

namespace KeySecurityAI.Services;

public class GrpcClientService : IDisposable
{
    private readonly GrpcChannel _channel;
    private readonly PolicyService.PolicyServiceClient _client;

    public GrpcClientService()
    {
        _channel = GrpcChannel.ForAddress("http://localhost:50051");
        _client = new PolicyService.PolicyServiceClient(_channel);
    }

    // Récupérer l'état de protection
    public async Task<PostureReply> GetPostureAsync()
    {
        return await _client.GetPostureAsync(new Empty());
    }

    // Envoyer une décision concernant une action en attente
    public async Task<ConsentReply> RespondToPendingActionAsync(
        string actionId,
        bool approved,
        string userNote = "")
    {
        var request = new ConsentRequest
        {
            ActionId = actionId,
            Approved = approved,
            UserNote = userNote
        };

        return await _client.RespondToPendingActionAsync(request);
    }

    // Fermer la connexion
    public void Dispose()
    {
        _channel.Dispose();
    }
}