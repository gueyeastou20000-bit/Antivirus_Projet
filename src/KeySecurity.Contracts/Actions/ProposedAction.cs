using KeySecurity.Contracts.Events;

namespace KeySecurity.Contracts.Actions;

public sealed record Evidence(string Kind, string Description, string? Reference = null);

public sealed record ProposedAction
{
    public required Guid Id { get; init; }
    public required string RequestedBy { get; init; }
    public required ActionKind Kind { get; init; }
    public required ActionRisk Risk { get; init; }
    public required string TargetDescription { get; init; }
    public required IReadOnlyList<Evidence> Evidence { get; init; }
    public required string Justification { get; init; }
    public double Confidence { get; init; } = 0.0;
    public DateTimeOffset ProposedAt { get; init; } = DateTimeOffset.UtcNow;
}

public sealed record ActionDecision(
    Guid ActionId,
    DecisionOutcome Outcome,
    string? Reason,
    DateTimeOffset DecidedAt);

public sealed record PendingAction(
    Guid ActionId, string Kind, string Target, string Justification,
    IReadOnlyList<Evidence> Evidence, DateTimeOffset ProposedAt);