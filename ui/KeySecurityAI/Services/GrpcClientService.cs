using Grpc.Net.Client;
using KeySecurity.IPC;
using System.Runtime.CompilerServices;

using EventGrpcClient = KeySecurity.IPC.Events.EventService.EventServiceClient;
using EventEmpty = KeySecurity.IPC.Events.Empty;
using EventRequest = KeySecurity.IPC.Events.SecurityEventRequest;

namespace KeySecurityAI.Services;

public class GrpcClientService : IDisposable
{
    private readonly GrpcChannel _channel;

    // Client gRPC des politiques
    private readonly PolicyService.PolicyServiceClient _client;

    // Client gRPC des événements
    private readonly EventGrpcClient _eventClient;

    public GrpcClientService()
    {
        _channel = GrpcChannel.ForAddress("http://localhost:50051");

        _client = new PolicyService.PolicyServiceClient(_channel);

        _eventClient = new EventGrpcClient(_channel);
    }

    // Récupérer l'état de protection
    public async Task<PostureReply> GetPostureAsync(
        CancellationToken cancellationToken = default)
    {
        return await _client.GetPostureAsync(
            new Empty(),
            cancellationToken: cancellationToken);
    }

    // Recevoir les actions en attente
    public async IAsyncEnumerable<PendingActionReply> StreamPendingActionsAsync(
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        using var call = _client.StreamPendingActions(
            new Empty(),
            cancellationToken: cancellationToken);

        while (await call.ResponseStream.MoveNext(cancellationToken))
        {
            yield return call.ResponseStream.Current;
        }
    }

    // Autoriser ou refuser une action
    public async Task<ConsentReply> RespondToPendingActionAsync(
        string actionId,
        bool approved,
        string userNote = "",
        CancellationToken cancellationToken = default)
    {
        var request = new ConsentRequest
        {
            ActionId = actionId,
            Approved = approved,
            UserNote = userNote
        };

        return await _client.RespondToPendingActionAsync(
            request,
            cancellationToken: cancellationToken);
    }

    // Recevoir les événements de sécurité en temps réel
    public async IAsyncEnumerable<EventRequest> StreamEventsAsync(
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        using var call = _eventClient.StreamEvents(
            new EventEmpty(),
            cancellationToken: cancellationToken);

        while (await call.ResponseStream.MoveNext(cancellationToken))
        {
            yield return call.ResponseStream.Current;
        }
    }

    // Envoyer un événement au serveur IPC
    public async Task<KeySecurity.IPC.Events.EventResponse> PublishEventAsync(
        EventRequest request,
        CancellationToken cancellationToken = default)
    {
        return await _eventClient.PublishEventAsync(
            request,
            cancellationToken: cancellationToken);
    }

    // Fermer la connexion
    public void Dispose()
    {
        _channel.Dispose();
    }
}