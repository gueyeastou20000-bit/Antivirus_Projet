using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Text;
using FluentAssertions;
using KeySecurity.Contracts.Bus;
using KeySecurity.Contracts.Events;
using KeySecurity.Contracts.Sandbox;
using KeySecurity.Core.Bus;
using KeySecurity.Sandbox;

namespace KeySecurity.Sandbox.Tests;

public sealed class ProgressiveTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("keysecurity-kdi-").FullName;
    private readonly StaticSandboxAnalyzer _static = new();

    private static readonly ProgressiveDownloadOptions Fast = new()
    {
        PollInterval = TimeSpan.FromMilliseconds(20),
        StableFor = TimeSpan.FromMilliseconds(120),
        MaxWait = TimeSpan.FromSeconds(10)
    };

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
    }

    private static byte[] Eicar() => Encoding.ASCII.GetBytes(
        string.Concat("X5O!P%@AP[4\\PZX54(P^)7CC)7}$", "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!", "$H+H*"));

    /// <summary>Entrée ZIP « stockée » avec tailles connues dans l'en-tête local (pas de data descriptor).</summary>
    private static byte[] ZipLocalEntry(string name, byte[] data)
    {
        var nameBytes = Encoding.UTF8.GetBytes(name);
        using var ms = new MemoryStream();
        using var w = new BinaryWriter(ms);
        w.Write(0x04034B50u);
        w.Write((ushort)20);
        w.Write((ushort)0);
        w.Write((ushort)0);
        w.Write((ushort)0);
        w.Write((ushort)0);
        w.Write(0u);
        w.Write((uint)data.Length);
        w.Write((uint)data.Length);
        w.Write((ushort)nameBytes.Length);
        w.Write((ushort)0);
        w.Write(nameBytes);
        w.Write(data);
        w.Flush();
        return ms.ToArray();
    }

    /// <summary>En-tête PE minimal : DOS header, signature PE, en-tête COFF, en-tête optionnel vide et une table de sections.</summary>
    private static byte[] PeHeaderWithSection(string sectionName, uint characteristics)
    {
        const int peOffset = 0x80;
        const int optionalSize = 0xE0;
        var data = new byte[peOffset + 24 + optionalSize + 40];
        data[0] = 0x4D; data[1] = 0x5A;
        BinaryPrimitives.WriteInt32LittleEndian(data.AsSpan(0x3C), peOffset);
        data[peOffset] = 0x50; data[peOffset + 1] = 0x45;
        BinaryPrimitives.WriteUInt16LittleEndian(data.AsSpan(peOffset + 6), 1);
        BinaryPrimitives.WriteUInt16LittleEndian(data.AsSpan(peOffset + 20), optionalSize);
        var section = peOffset + 24 + optionalSize;
        Encoding.ASCII.GetBytes(sectionName).CopyTo(data, section);
        BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(section + 36), characteristics);
        return data;
    }

    private static async Task WriteSlowlyAsync(string path, byte[][] chunks, TimeSpan delay, Task? waitAfterFirstChunk = null)
    {
        await using var stream = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.Read);
        for (var i = 0; i < chunks.Length; i++)
        {
            await stream.WriteAsync(chunks[i]);
            await stream.FlushAsync();
            if (i == 0 && waitAfterFirstChunk is not null)
                await waitAfterFirstChunk.WaitAsync(TimeSpan.FromSeconds(10));
            else
                await Task.Delay(delay);
        }
    }

    private async Task<List<DownloadProgress>> WatchAsync(ProgressiveDownloadAnalyzer analyzer, SandboxRequest request,
        Action<DownloadProgress>? onProgress = null)
    {
        var all = new List<DownloadProgress>();
        await foreach (var progress in analyzer.WatchAsync(request))
        {
            all.Add(progress);
            onProgress?.Invoke(progress);
        }
        return all;
    }

    // ---- Inspection partielle (déterministe, sans temps) ----

    [Fact]
    public void Partial_inspector_ignores_incomplete_pe_header()
    {
        var data = new byte[64];
        data[0] = 0x4D; data[1] = 0x5A;
        BinaryPrimitives.WriteInt32LittleEndian(data.AsSpan(0x3C), 0x80); // l'en-tête PE n'est pas encore arrivé

        PartialInspector.Inspect(data, data.Length, "setup.exe").Should().BeEmpty();
    }

    [Fact]
    public void Partial_inspector_detects_packer_and_rwx_section_from_header_alone()
    {
        var data = PeHeaderWithSection("UPX0", 0xE0000020);

        var names = PartialInspector.Inspect(data, data.Length, "setup.exe").Select(i => i.Name).ToList();

        names.Should().Contain(new[] { "pe_packer_section", "pe_rwx_section" });
    }

    [Fact]
    public void Partial_inspector_flags_invalid_pe_offset()
    {
        var data = new byte[128];
        data[0] = 0x4D; data[1] = 0x5A;
        BinaryPrimitives.WriteInt32LittleEndian(data.AsSpan(0x3C), -5);

        PartialInspector.Inspect(data, data.Length, "setup.exe").Select(i => i.Name).Should().Contain("pe_malformed");
    }

    [Fact]
    public void Partial_inspector_reads_zip_entry_names_from_local_headers()
    {
        var data = ZipLocalEntry("docs/readme.txt", Encoding.UTF8.GetBytes("bonjour"))
            .Concat(ZipLocalEntry("setup.exe", new byte[10]))
            .Concat(ZipLocalEntry("../evil.txt", new byte[3]))
            .ToArray();

        var names = PartialInspector.Inspect(data, data.Length, "pack.zip").Select(i => i.Name).ToList();

        names.Should().Contain(new[] { "archive_contains_executable", "archive_path_traversal" });
    }

    [Fact]
    public void Partial_inspector_stops_cleanly_on_truncated_zip_header()
    {
        var full = ZipLocalEntry("setup.exe", new byte[10]);
        var truncated = full[..20]; // en-tête local coupé en plein milieu

        var act = () => PartialInspector.Inspect(truncated, truncated.Length, "pack.zip");

        act.Should().NotThrow();
        act().Should().BeEmpty();
    }

    [Fact]
    public void Partial_inspector_uses_the_file_name_even_before_content_is_meaningful()
    {
        var data = Encoding.UTF8.GetBytes("x");
        PartialInspector.Inspect(data, data.Length, "facture.pdf.exe").Select(i => i.Name).Should().Contain("double_extension");
    }

    [Fact]
    public void Resolve_final_path_follows_browser_rename()
    {
        var final = Path.Combine(_dir, "setup.exe");
        var temp = final + ".crdownload";
        File.WriteAllText(final, "x");

        ProgressiveDownloadAnalyzer.ResolveFinalPath(temp).Should().Be(final);

        File.WriteAllText(temp, "x");
        ProgressiveDownloadAnalyzer.ResolveFinalPath(temp).Should().Be(temp);
    }

    // ---- Surveillance d'un fichier en cours d'écriture ----

    [Fact]
    public async Task Gradual_benign_download_ends_with_completed_report_and_kdi_score()
    {
        var path = Path.Combine(_dir, "notes.txt");
        var chunks = Enumerable.Range(0, 4).Select(i => Encoding.UTF8.GetBytes($"ligne {i}\n")).ToArray();
        var total = chunks.Sum(c => c.Length);
        var analyzer = new ProgressiveDownloadAnalyzer(_static, Fast);

        var writer = WriteSlowlyAsync(path, chunks, TimeSpan.FromMilliseconds(60));
        var progress = await WatchAsync(analyzer, new SandboxRequest(path, SourceUrl: "https://example.com/notes.txt"));
        await writer;

        var last = progress[^1];
        last.Phase.Should().Be(DownloadPhase.Completed);
        last.BytesSeen.Should().Be(total);
        last.FinalReport!.Verdict.Kind.Should().Be(SandboxVerdictKind.Benign);
        last.FinalScore!.Trust.Should().BeInRange(0, 1);
        progress.Should().NotContain(p => p.Phase == DownloadPhase.EarlyWarning);
    }

    [Fact]
    public async Task Suspicious_start_raises_early_warning_before_the_download_finishes()
    {
        var path = Path.Combine(_dir, "facture.pdf.exe");
        var first = new byte[100];
        var rest = new byte[300];
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var analyzer = new ProgressiveDownloadAnalyzer(_static, Fast);

        // L'écrivain attend l'alerte avant d'écrire la suite : l'ordre des événements est ainsi garanti.
        var writer = WriteSlowlyAsync(path, new[] { first, rest }, TimeSpan.FromMilliseconds(20), gate.Task);
        var progress = await WatchAsync(analyzer, new SandboxRequest(path), p =>
        {
            if (p.Phase == DownloadPhase.EarlyWarning)
                gate.TrySetResult();
        });
        await writer;

        var warningIndex = progress.FindIndex(p => p.Phase == DownloadPhase.EarlyWarning);
        var completedIndex = progress.FindIndex(p => p.Phase == DownloadPhase.Completed);
        warningIndex.Should().BeGreaterThanOrEqualTo(0);
        completedIndex.Should().BeGreaterThan(warningIndex);
        progress[warningIndex].BytesSeen.Should().Be(100);
        progress[warningIndex].PartialIndicators.Select(i => i.Name).Should().Contain("double_extension");
        progress[completedIndex].BytesSeen.Should().Be(400);
    }

    [Fact]
    public async Task Early_warning_is_emitted_only_once()
    {
        var path = Path.Combine(_dir, "facture.pdf.exe");
        var chunks = new[] { new byte[50], new byte[50], new byte[50] };
        var analyzer = new ProgressiveDownloadAnalyzer(_static, Fast);

        var writer = WriteSlowlyAsync(path, chunks, TimeSpan.FromMilliseconds(50));
        var progress = await WatchAsync(analyzer, new SandboxRequest(path));
        await writer;

        progress.Count(p => p.Phase == DownloadPhase.EarlyWarning).Should().Be(1);
    }

    [Fact]
    public async Task Download_still_being_written_is_abandoned_on_timeout_without_final_verdict()
    {
        var path = Path.Combine(_dir, "lent.bin");
        var options = new ProgressiveDownloadOptions
        {
            PollInterval = TimeSpan.FromMilliseconds(20),
            StableFor = TimeSpan.FromMilliseconds(50),
            MaxWait = TimeSpan.FromMilliseconds(400)
        };
        var analyzer = new ProgressiveDownloadAnalyzer(_static, options);

        // Le fichier reste ouvert en écriture bien après le délai maximal : il ne peut pas être considéré comme terminé.
        var writer = WriteSlowlyAsync(path, new[] { new byte[10], new byte[10] }, TimeSpan.FromMilliseconds(900));
        var progress = await WatchAsync(analyzer, new SandboxRequest(path));
        await writer;

        progress[^1].Phase.Should().Be(DownloadPhase.Abandoned);
        progress[^1].Reason.Should().Be("timeout");
        progress.Should().NotContain(p => p.Phase == DownloadPhase.Completed);
    }

    [Fact]
    public async Task File_that_never_appears_is_abandoned_on_timeout()
    {
        var options = new ProgressiveDownloadOptions
        {
            PollInterval = TimeSpan.FromMilliseconds(20),
            MaxWait = TimeSpan.FromMilliseconds(200)
        };
        var analyzer = new ProgressiveDownloadAnalyzer(_static, options);

        var progress = await WatchAsync(analyzer, new SandboxRequest(Path.Combine(_dir, "absent.bin")));

        progress.Should().ContainSingle().Which.Phase.Should().Be(DownloadPhase.Abandoned);
    }

    [Fact]
    public async Task Temporary_browser_file_is_never_treated_as_complete_but_rename_completes_it()
    {
        var final = Path.Combine(_dir, "notes.txt");
        var temp = final + ".crdownload";
        File.WriteAllText(temp, "bonjour");
        var analyzer = new ProgressiveDownloadAnalyzer(_static, Fast);

        // Le fichier temporaire est stable et lisible, mais seul le renommage final le fait passer à Completed.
        var watching = WatchAsync(analyzer, new SandboxRequest(temp));
        await Task.Delay(500);
        watching.IsCompleted.Should().BeFalse();

        File.Move(temp, final);
        var progress = await watching.WaitAsync(TimeSpan.FromSeconds(10));

        progress[^1].Phase.Should().Be(DownloadPhase.Completed);
        progress[^1].Path.Should().Be(final);
    }

    [Fact]
    public async Task Cancellation_stops_the_watch()
    {
        var path = Path.Combine(_dir, "jamais.bin");
        var analyzer = new ProgressiveDownloadAnalyzer(_static, Fast);
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(100));

        var act = async () =>
        {
            await foreach (var _ in analyzer.WatchAsync(new SandboxRequest(path), cts.Token)) { }
        };

        await act.Should().ThrowAsync<OperationCanceledException>();
    }

    // ---- Événements ----

    [Fact]
    public void Event_factory_builds_early_warning_without_hash_and_skips_in_progress()
    {
        var indicators = new[] { new SandboxIndicator("double_extension", 0.5, "x") };
        var request = new SandboxRequest(@"C:\dl\a.pdf.exe", CorrelationId: "c1");

        var warning = SandboxEventFactory.CreateFromProgress(
            new DownloadProgress(DownloadPhase.EarlyWarning, request.FilePath, 100, 0.5, indicators), request);
        var inProgress = SandboxEventFactory.CreateFromProgress(
            new DownloadProgress(DownloadPhase.InProgress, request.FilePath, 100, 0.0, indicators), request);

        inProgress.Should().BeNull();
        warning!.Metadata["phase"].Should().Be("early_warning");
        warning.Metadata["verdict"].Should().Be("Suspicious");
        warning.Metadata["bytes_seen"].Should().Be("100");
        warning.Target.Hash.Should().BeNull();
        warning.Severity.Should().Be(SeverityLevel.Medium);
        warning.CorrelationId.Should().Be("c1");
    }

    [Fact]
    public async Task Bus_subscriber_in_progressive_mode_publishes_early_warning_then_final()
    {
        var bus = new InMemoryEventBus();
        var events = new ConcurrentQueue<SecurityEvent>();
        var finalSeen = new TaskCompletionSource<SecurityEvent>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var listener = await bus.SubscribeAsync(
            new EventFilter(SourceModules: new HashSet<string> { "sandbox" }),
            evt =>
            {
                events.Enqueue(evt);
                if (evt.Metadata.TryGetValue("phase", out var phase) && phase == "final")
                    finalSeen.TrySetResult(evt);
                return ValueTask.CompletedTask;
            });

        await using var subscriber = new SandboxBusSubscriber(bus, _static, new ProgressiveDownloadAnalyzer(_static, Fast));
        await subscriber.StartAsync();

        var path = Path.Combine(_dir, "eicar.com");
        File.WriteAllBytes(path, Eicar());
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
            Metadata = new Dictionary<string, string> { ["source_url"] = "http://203.0.113.7/eicar.com" },
            CorrelationId = "dl-2"
        });

        var final = await finalSeen.Task.WaitAsync(TimeSpan.FromSeconds(10));

        final.Metadata["verdict"].Should().Be("Malicious");
        final.Metadata["kdi_reasons"].Should().Contain("source_non_https");
        final.Target.Hash.Should().HaveLength(64);
        final.CorrelationId.Should().Be("dl-2");

        var phases = events.Select(e => e.Metadata["phase"]).ToList();
        phases.Should().ContainInOrder("early_warning", "final");
    }
}
