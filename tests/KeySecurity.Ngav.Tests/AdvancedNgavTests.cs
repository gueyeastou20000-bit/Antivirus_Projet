using System.IO.Compression;
using System.Runtime.CompilerServices;
using System.Text;
using KeySecurity.Ngav;

public sealed class AdvancedNgavTests
{
    [Fact]
    public void Fuzzy_signatures_detect_near_duplicate_contents()
    {
        var original = Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat("programme de sécurité KEYSECURITY ", 100)));
        var modified = original.ToArray();
        modified[modified.Length / 2] ^= 0x01;
        var originalHash = FuzzyHashing.Compute(original)!;
        var similarHash = FuzzyHashing.Compute(modified)!;

        Assert.Equal(16, originalHash.Length);
        Assert.True(FuzzyHashing.Compare(originalHash, similarHash) >= 85);
        Assert.Contains(new SignatureScanner(knownFuzzySignatures: [new FuzzySignature(originalHash, "near-duplicate")])
            .ScanBytes(modified).Signals, signal => signal.Name == "fuzzy_signature_match");
    }

    [Fact]
    public void Yara_rules_are_applied_during_file_scans()
    {
        using var scanner = new FileScanner();
        var result = scanner.ScanBytes(Encoding.ASCII.GetBytes("KEYSECURITY_DEMO_YARA_MARKER_7F3A"), "demo.txt");

        Assert.Contains(result.Signals, signal => signal.Name == "yara_rule_match" && signal.Value == "KeySecurity_Demo_Marker");
    }

    [Fact]
    public void Elf_rwx_segments_are_flagged_without_execution()
    {
        var data = CreateElf64WithWritableExecutableSegment();
        var signals = StaticAnalyzer.Analyze(data);

        Assert.Contains(signals, signal => signal.Name == "writable_executable_segment");
    }

    [Fact]
    public void Office_macro_projects_and_auto_run_markers_are_flagged()
    {
        using var stream = new MemoryStream();
        using (var archive = new ZipArchive(stream, ZipArchiveMode.Create, leaveOpen: true))
        {
            var entry = archive.CreateEntry("word/vbaProject.bin");
            using var writer = new StreamWriter(entry.Open());
            writer.Write("Document_Open Shell( CreateObject");
        }

        var signals = StaticAnalyzer.Analyze(stream.ToArray());
        Assert.Contains(signals, signal => signal.Name == "office_vba_project");
        Assert.Contains(signals, signal => signal.Name == "office_macro_auto_run");
        Assert.Contains(signals, signal => signal.Name == "office_macro_suspicious_operations");
    }

    [Fact]
    public void Phishing_analyzer_checks_domain_reputation_and_attachment_type()
    {
        var analyzer = new PhishingAnalyzer(knownBadHosts: ["example.bad"]);
        var urlSignals = analyzer.AnalyzeUrl("https://login.example.bad/account");
        var attachment = analyzer.AnalyzeAttachment(Encoding.ASCII.GetBytes("safe test bytes"), "invoice.js");

        Assert.Contains(urlSignals, signal => signal.Name == "phishing_known_bad_domain");
        Assert.Contains(attachment.Scan.Signals, signal => signal.Name == "phishing_high_risk_attachment_type");
    }

    [Fact]
    public async Task Phishing_analyzer_adds_external_reputation_results()
    {
        var analyzer = new PhishingAnalyzer(reputationProvider: new FixedReputationProvider());
        var signals = await analyzer.AnalyzeUrlAsync("https://login.example.test");

        Assert.Contains(signals, signal => signal.Name == "phishing_reputation_malicious");
    }

    [Fact]
    public void Process_command_heuristics_detect_remote_script_execution()
    {
        var observedEvent = new NgavObservedEvent
        {
            Kind = NgavObservedEventKind.ProcessStarted,
            ProcessId = 50,
            ProcessName = "powershell.exe",
            CommandLine = "powershell -EncodedCommand ABC invoke-expression downloadstring",
            SourceEventId = "process-50"
        };

        var signals = new ProcessBehaviorAnalyzer().Analyze(observedEvent);
        Assert.Contains(signals, signal => signal.Name == "process_encoded_powershell");
        Assert.Contains(signals, signal => signal.Name == "process_download_then_execute");
    }

    [Fact]
    public void Sandbox_verdicts_are_consumed_by_hash_and_added_to_scan_results()
    {
        var data = Encoding.ASCII.GetBytes("harmless sandbox fixture");
        var hash = new SignatureScanner().ScanBytes(data).Sha256!;
        var cache = new SandboxVerdictCache();
        cache.Store(new NgavSandboxVerdict(hash, SandboxVerdictKind.Malicious, 0.96, DateTimeOffset.UtcNow));
        using var scanner = new FileScanner(sandboxVerdictCache: cache);

        Assert.Contains(scanner.ScanBytes(data).Signals, signal => signal.Name == "sandbox_verdict_malicious");
    }

    [Fact]
    public async Task Process_behavior_and_ransomware_canary_signals_are_normalized_and_forwarded()
    {
        var signals = new RecordingSignalSink();
        var alerts = new RecordingAlertSink();
        var proposals = new RecordingProposalSink();
        var cache = new SandboxVerdictCache();
        var monitor = new NgavEventMonitor(
            new EmptyEventSource(), signals, alerts, cache, proposals,
            ransomwareDetector: new RansomwareBehaviorDetector([Path.GetFullPath("canary.docx")], operationThreshold: 2));
        var firstFileEvent = new NgavObservedEvent
        {
            Kind = NgavObservedEventKind.FileModified, ProcessId = 123, ProcessName = "encryptor.exe",
            Path = "report.docx", SourceEventId = "event-1"
        };
        var canaryEvent = firstFileEvent with
        {
            Timestamp = firstFileEvent.Timestamp.AddMilliseconds(10),
            Path = Path.GetFullPath("canary.docx"),
            SourceEventId = "event-2"
        };

        await monitor.ProcessAsync(firstFileEvent);
        await monitor.ProcessAsync(canaryEvent);

        Assert.Contains(signals.Items, signal => signal.Detector == "ransomware_canary_touched");
        Assert.Contains(alerts.Items, alert => alert.Severity == NgavAlertSeverity.Critical);
        Assert.Contains(proposals.Items, proposal => proposal.Action == "SuspendProcess" && proposal.RequiresUserApproval);
        Assert.Contains(proposals.Items, proposal => proposal.Action == "RestoreFromBackup" && proposal.RequiresUserApproval);
    }

    [Fact]
    public void M1_file_event_fields_map_to_ngav_normalized_events()
    {
        var mapped = NgavM1EventMapper.Map(
            Guid.NewGuid(), "File", "Modified", DateTimeOffset.UtcNow,
            42, "word.exe", targetPath: "C:\\Docs\\report.docx");

        Assert.NotNull(mapped);
        Assert.Equal(NgavObservedEventKind.FileModified, mapped.Kind);
        Assert.Equal(42, mapped.ProcessId);
        Assert.Equal("word.exe", mapped.ProcessName);
    }

    private static byte[] CreateElf64WithWritableExecutableSegment()
    {
        var data = new byte[120 + 1024];
        data[0] = 0x7f;
        data[1] = (byte)'E';
        data[2] = (byte)'L';
        data[3] = (byte)'F';
        data[4] = 2; // ELFCLASS64
        data[5] = 1; // little endian
        data[6] = 1; // version
        BitConverter.GetBytes(64UL).CopyTo(data, 32); // program header offset
        BitConverter.GetBytes((ushort)56).CopyTo(data, 54);
        BitConverter.GetBytes((ushort)1).CopyTo(data, 56);
        BitConverter.GetBytes(1U).CopyTo(data, 64); // PT_LOAD
        BitConverter.GetBytes(7U).CopyTo(data, 68); // R | W | X
        BitConverter.GetBytes(120UL).CopyTo(data, 72);
        BitConverter.GetBytes(1024UL).CopyTo(data, 96);
        return data;
    }

    private sealed class EmptyEventSource : INgavEventSource
    {
        public async IAsyncEnumerable<NgavObservedEvent> SubscribeAsync(
            [EnumeratorCancellation] CancellationToken cancellationToken = default)
        {
            await Task.CompletedTask;
            yield break;
        }
    }

    private sealed class RecordingSignalSink : INgavSignalSink
    {
        public List<NgavNormalizedSignal> Items { get; } = [];
        public ValueTask PublishAsync(NgavNormalizedSignal signal, CancellationToken cancellationToken = default)
        {
            Items.Add(signal);
            return ValueTask.CompletedTask;
        }
    }

    private sealed class RecordingAlertSink : INgavAlertSink
    {
        public List<NgavAlert> Items { get; } = [];
        public ValueTask PublishAsync(NgavAlert alert, CancellationToken cancellationToken = default)
        {
            Items.Add(alert);
            return ValueTask.CompletedTask;
        }
    }

    private sealed class RecordingProposalSink : INgavResponseProposalSink
    {
        public List<NgavResponseProposal> Items { get; } = [];
        public ValueTask ProposeAsync(NgavResponseProposal proposal, CancellationToken cancellationToken = default)
        {
            Items.Add(proposal);
            return ValueTask.CompletedTask;
        }
    }

    private sealed class FixedReputationProvider : IUrlReputationProvider
    {
        public ValueTask<UrlReputationResult?> CheckAsync(Uri uri, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult<UrlReputationResult?>(new UrlReputationResult(true, "test-feed", uri.Host));
    }
}
