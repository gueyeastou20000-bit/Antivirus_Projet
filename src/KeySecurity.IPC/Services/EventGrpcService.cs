using System.Globalization;
using Grpc.Core;
using KeySecurity.Contracts.Bus;
using KeySecurity.Contracts.Events;
using KeySecurity.IPC.Events;

namespace KeySecurity.IPC.Services;

public sealed class EventGrpcService(IEventBus eventBus)
    : EventService.EventServiceBase
{
    public override async Task<EventResponse> PublishEvent(
        SecurityEventRequest request,
        ServerCallContext context)
    {
        if (!Guid.TryParse(request.Id, out var id))
            return Failure("Identifiant d'événement invalide.");

        if (!DateTimeOffset.TryParse(
                request.Timestamp,
                CultureInfo.InvariantCulture,
                DateTimeStyles.RoundtripKind,
                out var timestamp))
            return Failure("Date de l'événement invalide.");

        if (!Enum.IsDefined(typeof(EventCategory), request.Category) ||
            !Enum.IsDefined(typeof(EventType), request.Type) ||
            !Enum.IsDefined(typeof(SeverityLevel), request.Severity))
            return Failure("Catégorie, type ou gravité invalide.");

        if (string.IsNullOrWhiteSpace(request.SourceModule) ||
            string.IsNullOrWhiteSpace(request.Host) ||
            string.IsNullOrWhiteSpace(request.ProcessName))
            return Failure("Les informations obligatoires sont manquantes.");

        var securityEvent = new KeySecurity.Contracts.Events.SecurityEvent
        {
            Id = id,
            Timestamp = timestamp,
            Category = (EventCategory)request.Category,
            Type = (EventType)request.Type,
            Severity = (SeverityLevel)request.Severity,
            SourceModule = request.SourceModule,
            Host = request.Host,

            Actor = new Actor(
                request.ProcessName,
                request.ProcessId,
                EmptyToNull(request.User),
                EmptyToNull(request.ProcessHash)),

            Target = new KeySecurity.Contracts.Events.Target(
                EmptyToNull(request.TargetPath),
                EmptyToNull(request.TargetHash),
                EmptyToNull(request.RemoteAddress),
                request.Port > 0 ? request.Port : null),

            Metadata = request.Metadata.ToDictionary(
                item => item.Key,
                item => item.Value),

            CorrelationId = EmptyToNull(request.CorrelationId),
            RawPayload = EmptyToNull(request.RawPayload)
        };

        await eventBus.PublishAsync(
            securityEvent,
            context.CancellationToken);

        return new EventResponse
        {
            Success = true,
            Message = "Événement transmis avec succès."
        };
    }

    public override async Task StreamEvents(
        KeySecurity.IPC.Events.Empty request,
        IServerStreamWriter<SecurityEventRequest> responseStream,
        ServerCallContext context)
    {
        await foreach (var evt in eventBus.SubscribeAsync(
            new EventFilter(),
            context.CancellationToken))
        {
            var message = new SecurityEventRequest
            {
                Id = evt.Id.ToString(),
                Timestamp = evt.Timestamp.ToString("O"),
                Category = (int)evt.Category,
                Type = (int)evt.Type,
                Severity = (int)evt.Severity,
                SourceModule = evt.SourceModule,
                Host = evt.Host,
                ProcessName = evt.Actor.ProcessName,
                ProcessId = evt.Actor.Pid,
                User = evt.Actor.User ?? "",
                ProcessHash = evt.Actor.Hash ?? "",
                TargetPath = evt.Target.Path ?? "",
                TargetHash = evt.Target.Hash ?? "",
                RemoteAddress = evt.Target.RemoteAddress ?? "",
                Port = evt.Target.Port ?? 0,
                CorrelationId = evt.CorrelationId ?? "",
                RawPayload = evt.RawPayload ?? ""
            };

            foreach (var item in evt.Metadata)
            {
                message.Metadata[item.Key] = item.Value;
            }

            await responseStream.WriteAsync(message);
        }
    }

    private static EventResponse Failure(string message)
    {
        return new EventResponse
        {
            Success = false,
            Message = message
        };
    }

    private static string? EmptyToNull(string value)
    {
        return string.IsNullOrWhiteSpace(value) ? null : value;
    }
}