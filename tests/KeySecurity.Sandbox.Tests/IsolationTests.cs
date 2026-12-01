using System.Text;
using FluentAssertions;
using KeySecurity.Contracts.Sandbox;
using KeySecurity.Sandbox;

namespace KeySecurity.Sandbox.Tests;

public sealed class IsolationTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("keysecurity-iso-").FullName;
    private readonly StaticSandboxAnalyzer _static = new();

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
    }

    private string Write(string name, byte[] content)
    {
        var path = Path.Combine(_dir, name);
        File.WriteAllBytes(path, content);
        return path;
    }

    // Faux PE : commence par MZ mais n'est pas valide. L'analyse statique le juge donc Suspicious (pe_malformed).
    private string SuspiciousExe(string name = "setup.exe")
    {
        var bytes = new byte[2048];
        bytes[0] = 0x4D; bytes[1] = 0x5A;
        return Write(name, bytes);
    }

    private static BehaviorObservation Observation(
        bool executed = true, int canary = 0, string[]? runKeys = null, string[]? network = null,
        string[]? spawned = null, string? error = null) =>
        new(executed, false, spawned ?? Array.Empty<string>(), 0, Array.Empty<string>(), canary,
            runKeys ?? Array.Empty<string>(), Array.Empty<string>(), Array.Empty<string>(),
            network ?? Array.Empty<string>(), error);

    private sealed class FakeBackend : IIsolationBackend
    {
        private int _calls;
        private int _current;
        private int _maxConcurrent;

        public Func<IsolationRun, BehaviorObservation?> Handler { get; init; } = _ => null;
        public TimeSpan Delay { get; init; } = TimeSpan.Zero;
        public IsolationRun? LastRun { get; private set; }
        public int Calls => Volatile.Read(ref _calls);
        public int MaxConcurrent => Volatile.Read(ref _maxConcurrent);

        public async Task<BehaviorObservation?> RunAsync(IsolationRun run, CancellationToken ct)
        {
            Interlocked.Increment(ref _calls);
            LastRun = run;
            var now = Interlocked.Increment(ref _current);
            int seen;
            while (now > (seen = Volatile.Read(ref _maxConcurrent)))
                Interlocked.CompareExchange(ref _maxConcurrent, now, seen);
            try
            {
                if (Delay > TimeSpan.Zero)
                    await Task.Delay(Delay, ct);
                return Handler(run);
            }
            finally
            {
                Interlocked.Decrement(ref _current);
            }
        }
    }

    [Fact]
    public async Task Ransomware_like_behavior_gives_malicious_in_isolated_mode()
    {
        var backend = new FakeBackend { Handler = _ => Observation(canary: 20) };
        using var analyzer = new IsolatedSandboxAnalyzer(_static, backend);

        var report = await analyzer.AnalyzeAsync(new SandboxRequest(SuspiciousExe()));

        report.Verdict.Kind.Should().Be(SandboxVerdictKind.Malicious);
        report.Verdict.Mode.Should().Be(SandboxAnalysisMode.Isolated);
        report.Indicators.Select(i => i.Name).Should().Contain("ransomware_like_activity");
        backend.LastRun!.RunFileName.Should().Be("sample.exe");
    }

    [Fact]
    public async Task Clean_observation_keeps_static_suspicion_but_switches_to_isolated_mode()
    {
        var backend = new FakeBackend { Handler = _ => Observation() };
        using var analyzer = new IsolatedSandboxAnalyzer(_static, backend);

        var report = await analyzer.AnalyzeAsync(new SandboxRequest(SuspiciousExe()));

        report.Verdict.Kind.Should().Be(SandboxVerdictKind.Suspicious);
        report.Verdict.Mode.Should().Be(SandboxAnalysisMode.Isolated);
    }

    [Fact]
    public async Task Persistence_and_network_attempts_raise_the_risk()
    {
        var backend = new FakeBackend
        {
            Handler = _ => Observation(runKeys: new[] { @"HKCU:\Run\x=evil.exe" }, network: new[] { "203.0.113.7:443" })
        };
        using var analyzer = new IsolatedSandboxAnalyzer(_static, backend);

        var staticReport = await _static.AnalyzeAsync(new SandboxRequest(SuspiciousExe("a.exe")));
        var report = await analyzer.AnalyzeAsync(new SandboxRequest(SuspiciousExe("b.exe")));

        report.Indicators.Select(i => i.Name).Should().Contain(new[] { "persistence_run_key", "network_attempt" });
        report.RiskScore.Should().BeGreaterThan(staticReport.RiskScore);
    }

    [Fact]
    public async Task Missing_backend_result_falls_back_to_static_report()
    {
        var backend = new FakeBackend { Handler = _ => null };
        using var analyzer = new IsolatedSandboxAnalyzer(_static, backend);

        var report = await analyzer.AnalyzeAsync(new SandboxRequest(SuspiciousExe()));

        report.Verdict.Mode.Should().Be(SandboxAnalysisMode.StaticOnly);
        report.Verdict.Kind.Should().Be(SandboxVerdictKind.Suspicious);
        report.Indicators.Select(i => i.Name).Should().Contain("isolation_unavailable");
    }

    [Fact]
    public async Task Backend_io_failure_falls_back_to_static_report()
    {
        var backend = new FakeBackend { Handler = _ => throw new IOException("antivirus hôte a bloqué la copie") };
        using var analyzer = new IsolatedSandboxAnalyzer(_static, backend);

        var report = await analyzer.AnalyzeAsync(new SandboxRequest(SuspiciousExe()));

        report.Verdict.Mode.Should().Be(SandboxAnalysisMode.StaticOnly);
        report.Indicators.Select(i => i.Name).Should().Contain("isolation_unavailable");
    }

    [Fact]
    public async Task Guest_error_is_reported_in_the_indicator()
    {
        var backend = new FakeBackend { Handler = _ => Observation(executed: false, error: "Lancement impossible.") };
        using var analyzer = new IsolatedSandboxAnalyzer(_static, backend);

        var report = await analyzer.AnalyzeAsync(new SandboxRequest(SuspiciousExe()));

        report.Indicators.Single(i => i.Name == "isolation_unavailable").Description.Should().Contain("Lancement impossible.");
    }

    [Fact]
    public async Task Eicar_and_benign_files_are_not_executed()
    {
        var backend = new FakeBackend { Handler = _ => Observation() };
        using var analyzer = new IsolatedSandboxAnalyzer(_static, backend);

        var eicar = Encoding.ASCII.GetBytes(string.Concat("X5O!P%@AP[4\\PZX54(P^)7CC)7}$", "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!", "$H+H*"));
        var eicarReport = await analyzer.AnalyzeAsync(new SandboxRequest(Write("e.com", eicar)));
        var textReport = await analyzer.AnalyzeAsync(new SandboxRequest(Write("n.txt", Encoding.UTF8.GetBytes("bonjour"))));

        eicarReport.Verdict.Kind.Should().Be(SandboxVerdictKind.Malicious);
        textReport.Verdict.Kind.Should().Be(SandboxVerdictKind.Benign);
        backend.Calls.Should().Be(0);
    }

    [Fact]
    public async Task Benign_files_are_executed_only_when_requested()
    {
        var backend = new FakeBackend { Handler = _ => Observation() };
        using var analyzer = new IsolatedSandboxAnalyzer(_static, backend, new IsolatedSandboxOptions { RunOnBenign = true });

        // Un script anodin : jugé Benign par l'analyse statique (poids 0,10 < seuil).
        var path = Write("hello.bat", Encoding.ASCII.GetBytes("@echo off\r\necho bonjour\r\n"));
        await analyzer.AnalyzeAsync(new SandboxRequest(path));

        backend.Calls.Should().Be(1);
        backend.LastRun!.RunFileName.Should().Be("sample.bat");
    }

    [Fact]
    public async Task Dll_files_are_not_executed()
    {
        var backend = new FakeBackend { Handler = _ => Observation() };
        using var analyzer = new IsolatedSandboxAnalyzer(_static, backend);

        var bytes = new byte[2048];
        bytes[0] = 0x4D; bytes[1] = 0x5A;
        var report = await analyzer.AnalyzeAsync(new SandboxRequest(Write("lib.dll", bytes)));

        backend.Calls.Should().Be(0);
        report.Verdict.Mode.Should().Be(SandboxAnalysisMode.StaticOnly);
    }

    [Fact]
    public async Task Isolated_runs_are_serialized()
    {
        var backend = new FakeBackend { Handler = _ => Observation(), Delay = TimeSpan.FromMilliseconds(60) };
        using var analyzer = new IsolatedSandboxAnalyzer(_static, backend);

        var tasks = Enumerable.Range(0, 4)
            .Select(i => analyzer.AnalyzeAsync(new SandboxRequest(SuspiciousExe($"s{i}.exe"))));
        await Task.WhenAll(tasks);

        backend.Calls.Should().Be(4);
        backend.MaxConcurrent.Should().Be(1);
    }

    [Fact]
    public void Observation_parser_accepts_scalar_strings_where_powershell_collapses_single_item_lists()
    {
        const string json = """
            {"executed":true,"timedOut":false,"spawnedProcesses":"cmd.exe|cmd /c dir","filesCreatedCount":3,
             "droppedExecutables":["C:\\x.exe"],"canaryModified":2,"runKeys":"HKCU:\\Run\\a=b","scheduledTasks":[],
             "startupFiles":[],"network":["203.0.113.7:443"],"error":null}
            """;

        BehaviorObservation.TryParse(json, out var observation).Should().BeTrue();

        observation!.Executed.Should().BeTrue();
        observation.SpawnedProcesses.Should().ContainSingle().Which.Should().StartWith("cmd.exe");
        observation.RunKeysAdded.Should().HaveCount(1);
        observation.CanaryFilesModified.Should().Be(2);
        observation.NetworkAttempts.Should().Equal("203.0.113.7:443");
    }

    [Theory]
    [InlineData("pas du json")]
    [InlineData("[1,2,3]")]
    [InlineData("")]
    public void Observation_parser_rejects_invalid_input(string json)
    {
        BehaviorObservation.TryParse(json, out var observation).Should().BeFalse();
        observation.Should().BeNull();
    }

    [Fact]
    public void Observation_parser_bounds_hostile_values()
    {
        var huge = new string('x', 5000);
        var json = $$"""{"executed":true,"canaryModified":999999999,"runKeys":["{{huge}}"],"error":"{{huge}}"}""";

        BehaviorObservation.TryParse(json, out var observation).Should().BeTrue();

        observation!.CanaryFilesModified.Should().BeLessThanOrEqualTo(1_000_000);
        observation.RunKeysAdded.Single().Length.Should().BeLessThanOrEqualTo(300);
        observation.Error!.Length.Should().BeLessThanOrEqualTo(300);
    }

    [Fact]
    public void Scorer_returns_nothing_when_sample_was_not_executed()
    {
        BehaviorScorer.Score(Observation(executed: false, canary: 20)).Should().BeEmpty();
    }

    [Fact]
    public void Scorer_flags_only_sensitive_child_processes()
    {
        var harmless = BehaviorScorer.Score(Observation(spawned: new[] { "calc.exe|calc" }));
        var sensitive = BehaviorScorer.Score(Observation(spawned: new[] { "PowerShell.exe|powershell -enc AAA" }));

        harmless.Should().BeEmpty();
        sensitive.Select(i => i.Name).Should().Contain("suspicious_child_process");
    }

    [Fact]
    public void Windows_sandbox_configuration_is_locked_down()
    {
        var run = new IsolationRun(@"C:\x\a.exe", "sample.exe", TimeSpan.FromSeconds(30));
        var xml = WindowsSandboxBackend.BuildConfiguration(@"C:\tmp\in & out", @"C:\tmp\out", run);

        xml.Should().Contain("<Networking>Disable</Networking>");
        xml.Should().Contain("<ClipboardRedirection>Disable</ClipboardRedirection>");
        xml.Should().Contain("<HostFolder>C:\\tmp\\in &amp; out</HostFolder>");
        xml.Should().Contain("-Sample C:\\ks\\in\\sample.exe");
        xml.Should().Contain("-Seconds 30");

        // Le dossier de l'échantillon est en lecture seule, le dossier de résultats est le seul inscriptible.
        var firstFolder = xml[..xml.IndexOf("</MappedFolder>", StringComparison.Ordinal)];
        firstFolder.Should().Contain("<ReadOnly>true</ReadOnly>");
        xml.Should().Contain("<ReadOnly>false</ReadOnly>");
    }

    [Fact]
    public void Guest_script_contains_the_key_safety_and_observation_steps()
    {
        GuestScript.Content.Should().Contain("canary_");
        GuestScript.Content.Should().Contain("Save-Result");
        GuestScript.Content.Should().Contain("shutdown.exe /s /t 0");
    }
}
