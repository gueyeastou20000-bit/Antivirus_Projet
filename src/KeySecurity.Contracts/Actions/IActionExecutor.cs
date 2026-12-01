namespace KeySecurity.Contracts.Actions;

public interface IActionExecutor
{
    Task<ActionDecision> RequestAsync(ProposedAction action, CancellationToken ct = default);
}