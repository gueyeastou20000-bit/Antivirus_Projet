using System.IO.Compression;
using System.Text;
using FluentAssertions;
using KeySecurity.Contracts.Bus;
using KeySecurity.Contracts.Events;
using KeySecurity.Contracts.Sandbox;
using KeySecurity.Core.Bus;
using KeySecurity.Sandbox;

namespace KeySecurity.Sandbox.Tests;

public sealed class SandboxTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("keysecurity-sandbox-").FullName;
    private readonly StaticSandboxAnalyzer _analyzer = new();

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

    private static byte[] Eicar() => Encoding.ASCII.GetBytes(
        string.Concat("X5O!P%@AP[4\\PZX54(P^)7CC)7}$", "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!", "$H+H*"));

    private static byte[] Zip(params (string Name, string Content)[] entries)
    {
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var (name, content) in entries)
            {
                var entry = zip.CreateEntry(name);
                using var writer = new StreamWriter(entry.Open());
                writer.Write(content);
            }
        }
        return ms.ToArray();
    }

    [Fact]
    public void Entropy_of_constant_data_is_zero_and_of_uniform_data_is_eight()
    {
        EntropyCounter.Compute(new byte[1024]).Should().Be(0);

        var uniform = new byte[256 * 4];
        for (var i = 0; i < uniform.Length; i++) uniform[i] = (byte)(i % 256);
        EntropyCounter.Compute(uniform).Should().BeApproximately(8.0, 1e-9);
    }

    [Fact]
    public async Task Eicar_is_malicious_with_full_confidence()
    {
        var report = await _analyzer.AnalyzeAsync(new SandboxRequest(Write("eicar.com", Eicar())));
        report.Verdict.Kind.Should().Be(SandboxVerdictKind.Malicious);
        report.Verdict.Confidence.Should().Be(1.0);
        report.Verdict.Sha256.Should().HaveLength(64);
    }

    [Fact]
    public async Task Plain_text_is_benign_but_never_with_full_confidence()
    {
        var report = await _analyzer.AnalyzeAsync(new SandboxRequest(Write("notes.txt", Encoding.UTF8.GetBytes("bonjour"))));
        report.Verdict.Kind.Should().Be(SandboxVerdictKind.Benign);
        report.Verdict.Mode.Should().Be(SandboxAnalysisMode.StaticOnly);
        report.Verdict.Confidence.Should().BeLessThan(1.0);
    }

    [Fact]
    public async Task Sha256_is_stable_for_same_content()
    {
        var a = await _analyzer.AnalyzeAsync(new SandboxRequest(Write("a.txt", Encoding.UTF8.GetBytes("x"))));
        var b = await _analyzer.AnalyzeAsync(new SandboxRequest(Write("b.txt", Encoding.UTF8.GetBytes("x"))));
        a.Verdict.Sha256.Should().Be(b.Verdict.Sha256);
    }

    [Fact]
    public async Task Executable_content_named_as_image_is_flagged()
    {
        var content = new byte[2048];
        content[0] = 0x4D; content[1] = 0x5A;
        var report = await _analyzer.AnalyzeAsync(new SandboxRequest(Write("photo.jpg", content)));
        report.Indicators.Select(i => i.Name).Should().Contain("extension_mismatch").And.Contain("pe_malformed");
        report.Verdict.Kind.Should().Be(SandboxVerdictKind.Suspicious);
    }

    [Fact]
    public async Task Double_extension_is_flagged()
    {
        var report = await _analyzer.AnalyzeAsync(new SandboxRequest(Write("facture.pdf.exe", Encoding.UTF8.GetBytes("x"))));
        report.Indicators.Select(i => i.Name).Should().Contain("double_extension");
        report.Verdict.Kind.Should().Be(SandboxVerdictKind.Suspicious);
    }

    [Fact]
    public async Task Original_file_name_overrides_temp_name()
    {
        var path = Write("download.tmp", Encoding.UTF8.GetBytes("x"));
        var report = await _analyzer.AnalyzeAsync(new SandboxRequest(path, OriginalFileName: "facture.pdf.exe"));
        report.Indicators.Select(i => i.Name).Should().Contain("double_extension");
    }

    [Fact]
    public async Task Zip_with_path_traversal_and_executable_is_flagged_but_never_malicious()
    {
        var path = Write("pack.zip", Zip(("../evil.txt", "x"), ("setup.exe", "x"), ("a/readme.pdf.scr", "x")));
        var report = await _analyzer.AnalyzeAsync(new SandboxRequest(path));
        report.Indicators.Select(i => i.Name).Should().Contain(
            new[] { "archive_path_traversal", "archive_contains_executable", "archive_double_extension" });
        report.Verdict.Kind.Should().Be(SandboxVerdictKind.Suspicious);
        report.Verdict.Kind.Should().NotBe(SandboxVerdictKind.Malicious);
    }

    [Fact]
    public async Task Harmless_zip_is_benign()
    {
        var report = await _analyzer.AnalyzeAsync(new SandboxRequest(Write("ok.zip", Zip(("docs/readme.txt", "bonjour")))));
        report.Verdict.Kind.Should().Be(SandboxVerdictKind.Benign);
    }

    [Fact]
    public async Task Oversized_file_gives_unknown_verdict_with_hash()
    {
        var small = new StaticSandboxAnalyzer(new StaticSandboxOptions { MaxFileSizeBytes = 4 });
        var report = await small.AnalyzeAsync(new SandboxRequest(Write("big.bin", new byte[64])));
        report.Verdict.Kind.Should().Be(SandboxVerdictKind.Unknown);
        report.Verdict.Sha256.Should().HaveLength(64);
    }

    [Fact]
    public async Task Missing_file_throws()
    {
        var act = () => _analyzer.AnalyzeAsync(new SandboxRequest(Path.Combine(_dir, "absent.bin")));
        await act.Should().ThrowAsync<FileNotFoundException>();
    }

    [Fact]
    public async Task Kdi_trust_drops_for_http_ip_source_and_for_risky_file()
    {
        var kdi = new KdiAnalyzer(_analyzer);
        var clean = Write("clean.txt", Encoding.UTF8.GetBytes("bonjour"));

        var good = await kdi.ScoreAsync(new SandboxRequest(clean, SourceUrl: "https://example.com/a.txt"));
        var bad = await kdi.ScoreAsync(new SandboxRequest(clean, SourceUrl: "http://203.0.113.7/a.txt"));
        bad.Trust.Should().BeLessThan(good.Trust);
        bad.Reasons.Should().Contain(new[] { "source_non_https", "source_ip_literal" });

        var risky = await kdi.ScoreAsync(new SandboxRequest(Write("x.pdf.exe", Encoding.UTF8.GetBytes("x"))));
        risky.Trust.Should().BeLessThan(good.Trust);
        risky.Trust.Should().BeInRange(0, 1);
    }

    [Fact]
    public async Task Event_factory_maps_report_to_download_event()
    {
        var path = Write("eicar.com", Eicar());
        var request = new SandboxRequest(path, CorrelationId: "corr-1");
        var report = await _analyzer.AnalyzeAsync(request);

        var evt = SandboxEventFactory.Create(report, request);

        evt.Category.Should().Be(EventCategory.Download);
        evt.Type.Should().Be(EventType.Detected);
        evt.Severity.Should().Be(SeverityLevel.Critical);
        evt.SourceModule.Should().Be("sandbox");
        evt.CorrelationId.Should().Be("corr-1");
        evt.Target.Hash.Should().Be(report.Verdict.Sha256);
        evt.Metadata["verdict"].Should().Be("Malicious");
        evt.Metadata["indicators"].Should().Contain("eicar_test_file");
    }

    [Fact]
    public async Task Bus_subscriber_turns_download_created_into_verdict_event()
    {
        var bus = new InMemoryEventBus();
        var received = new TaskCompletionSource<SecurityEvent>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var listener = await bus.SubscribeAsync(
            new EventFilter(SourceModules: new HashSet<string> { "sandbox" }),
            evt => { received.TrySetResult(evt); return ValueTask.CompletedTask; });

        await using var subscriber = new SandboxBusSubscriber(bus, _analyzer);
        await subscriber.StartAsync();

        var path = Write("dl.com", Eicar());
        await bus.PublishAsync(new SecurityEvent
        {
            Id = Guid.NewGuid(),
            Timestamp = DateTimeOffset.UtcNow,
            Category = EventCategory.Download,
            Type = EventType.Created,
            Severity = SeverityLevel.Info,
            SourceModule = "agent",
            Host = "test",
            Actor = new Actor("browser", 1, null, null),
            Target = new Target(path, null, null, null),
            Metadata = new Dictionary<string, string>(),
            CorrelationId = "dl-1"
        });

        var verdictEvent = await received.Task.WaitAsync(TimeSpan.FromSeconds(5));
        verdictEvent.Metadata["verdict"].Should().Be("Malicious");
        verdictEvent.CorrelationId.Should().Be("dl-1");
    }
}
