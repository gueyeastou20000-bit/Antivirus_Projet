using KeySecurity.Intelligence.Core.Models;

namespace KeySecurity.Intelligence.Core.Abstractions;

public interface IEventCorrelator
{
    Task<CorrelationResult> CorrelateAsync(
        IReadOnlyCollection<SecurityEvent> events,
        CancellationToken cancellationToken = default);
}