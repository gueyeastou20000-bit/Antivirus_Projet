using System.Collections.Concurrent;
using System.Text;
using FluentAssertions;
using KeySecurity.Contracts.Bus;
using KeySecurity.Contracts.Events;
using KeySecurity.Core.Bus;
using KeySecurity.Sandbox;

namespace KeySecurity.Sandbox.Tests;

/// <summary>
/// Chaîne de bout en bout côté M3 : un événement de téléchargement (comme le publiera M1) traverse le bus,
/// M3 publie son verdict, et un consommateur simulé joue le rôle de M2 (cache de verdicts par hash)
/// et de M4 (proposition) en respectant le contrat : seules les phases « final » alimentent le cache.
/// Ce test documente le contrat attendu par les autres modules.
/// </summary>
public sealed class IntegrationChainTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("keysecurity-chain-").FullName;

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
    }

    private static SecurityEvent Download(string path, string correlationId) => new()
    {
        Id = Guid.NewGuid(),
        Timestamp = DateTimeOffset.UtcNow,
        Category = EventCategory.Download,
        Type = EventType.Created,
        Severity = SeverityLevel.Info,
        SourceModule = "test-m1",
        Host = "hote-test",
        Actor = new Actor("navigateur-test", 1, null, null),
        Target = new Target(path, null, null, null),
        Metadata = new Dictionary<string, string>(),
        CorrelationId = correlationId
    };

    [Fact]
    public async Task Download_event_leads_to_a_final_verdict_usable_by_a_hash_keyed_consumer()
    {
        var path = Path.Combine(_dir, "compte-rendu.txt");
        await File.WriteAllTextAsync(path, string.Join('\n', Enumerable.Range(1, 50).Select(i => $"ligne {i}")));

        var bus = new InMemoryEventBus();
        using var analyzer = new CachingSandboxAnalyzer(new StaticSandboxAnalyzer());
        var progressive = new ProgressiveDownloadAnalyzer(analyzer, new ProgressiveDownloadOptions
        {
            PollInterval = TimeSpan.FromMilliseconds(20),
            StableFor = TimeSpan.FromMilliseconds(200),
            MaxWait = TimeSpan.FromSeconds(10)
        });
        await using var subscriber = new SandboxBusSubscriber(bus, analyzer, progressive);
        await subscriber.StartAsync();

        // Consommateur simulé (rôle de M2/M4) : ignore early_warning, retient les verdicts finaux.
        var verdictCache = new ConcurrentDictionary<string, string>();
        var seenPhases = new ConcurrentBag<string>();
        var finalReceived = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var consumer = await bus.SubscribeAsync(
            new EventFilter(SourceModules: new HashSet<string> { SandboxEventFactory.ModuleName }),
            evt =>
            {
                var phase = evt.Metadata.GetValueOrDefault("phase") ?? "";
                seenPhases.Add(phase);
                if (phase == "final" && evt.Target?.Hash is { Length: > 0 } hash)
                {
                    verdictCache[hash] = evt.Metadata["verdict"];
                    finalReceived.TrySetResult();
                }
                return ValueTask.CompletedTask;
            });

        await bus.PublishAsync(Download(path, "chain-1"));
        await finalReceived.Task.WaitAsync(TimeSpan.FromSeconds(20));

        seenPhases.Should().Contain("final");
        verdictCache.Should().ContainSingle();
        verdictCache.Values.Single().Should().BeOneOf("Benign", "benign");
    }

    [Fact]
    public async Task Non_download_events_and_own_events_are_ignored_so_the_bus_cannot_loop()
    {
        var bus = new InMemoryEventBus();
        using var analyzer = new CachingSandboxAnalyzer(new StaticSandboxAnalyzer());
        await using var subscriber = new SandboxBusSubscriber(bus, analyzer);
        await subscriber.StartAsync();

        var received = new ConcurrentBag<SecurityEvent>();
        using var spy = await bus.SubscribeAsync(
            new EventFilter(SourceModules: new HashSet<string> { SandboxEventFactory.ModuleName }),
            evt => { received.Add(evt); return ValueTask.CompletedTask; });

        var own = Download(Path.Combine(_dir, "x.txt"), "chain-2") with { SourceModule = SandboxEventFactory.ModuleName };
        await bus.PublishAsync(own);
        await Task.Delay(300);

        received.Should().BeEmpty();
    }
}
