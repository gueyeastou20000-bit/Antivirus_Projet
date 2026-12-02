using System.Text;
using FluentAssertions;
using KeySecurity.Contracts.Sandbox;
using KeySecurity.Sandbox;

namespace KeySecurity.Sandbox.Tests;

public sealed class AdvancedTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("keysecurity-adv-").FullName;

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
    }

    private static SandboxReport Report(double risk, params string[] indicatorNames) =>
        new(new SandboxVerdict(new string('b', 64), risk >= 0.3 ? SandboxVerdictKind.Suspicious : SandboxVerdictKind.Benign, 0.6,
                SandboxAnalysisMode.StaticOnly, DateTimeOffset.UtcNow),
            "a.exe", 1, "Pe", 0, risk,
            indicatorNames.Select(n => new SandboxIndicator(n, n == "signature_valid" ? 0.0 : 0.1, n)).ToList(), "test");

    // ---- Règles sur les imports ----

    [Fact]
    public void Imports_injection_pattern_is_flagged()
    {
        var names = ImportRules.Evaluate(new[] { "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "ExitProcess" })
            .Select(i => i.Name);
        names.Should().Contain("pe_api_process_injection");
    }

    [Fact]
    public void Imports_hollowing_pattern_is_flagged()
    {
        var names = ImportRules.Evaluate(new[] { "NtUnmapViewOfSection", "WriteProcessMemory", "ResumeThread" }).Select(i => i.Name);
        names.Should().Contain("pe_api_process_injection");
    }

    [Fact]
    public void Imports_ansi_and_wide_variants_are_treated_alike()
    {
        ImportRules.Evaluate(new[] { "SetWindowsHookExW" }).Select(i => i.Name).Should().Contain("pe_api_keylogging");
        ImportRules.Evaluate(new[] { "SetWindowsHookExA" }).Select(i => i.Name).Should().Contain("pe_api_keylogging");
    }

    [Fact]
    public void Imports_ransomware_pattern_needs_all_three_ingredients()
    {
        ImportRules.Evaluate(new[] { "CryptEncrypt", "FindFirstFileW", "FindNextFileW", "MoveFileExW" })
            .Select(i => i.Name).Should().Contain("pe_api_ransomware_pattern");
        ImportRules.Evaluate(new[] { "CryptEncrypt", "FindFirstFileW", "FindNextFileW" })
            .Select(i => i.Name).Should().NotContain("pe_api_ransomware_pattern");
    }

    [Fact]
    public void Imports_ordinary_program_raises_nothing()
    {
        var common = new[] { "CreateFileW", "ReadFile", "WriteFile", "CloseHandle", "IsDebuggerPresent", "GetProcAddress", "LoadLibraryW",
            "HeapAlloc", "HeapFree", "GetLastError", "ExitProcess", "GetModuleHandleW" };
        ImportRules.Evaluate(common).Should().BeEmpty();
    }

    [Fact]
    public void Imports_loader_with_almost_no_imports_is_flagged_but_not_a_big_program()
    {
        ImportRules.Evaluate(new[] { "GetProcAddress", "LoadLibraryA", "ExitProcess" })
            .Select(i => i.Name).Should().Contain("pe_api_dynamic_resolution");
        ImportRules.Evaluate(Enumerable.Range(0, 30).Select(i => $"Func{i}").Concat(new[] { "GetProcAddress", "LoadLibraryA" }).ToArray())
            .Select(i => i.Name).Should().NotContain("pe_api_dynamic_resolution");
    }

    [Fact]
    public void Imports_empty_list_gives_nothing()
    {
        ImportRules.Evaluate(Array.Empty<string>()).Should().BeEmpty();
    }

    // ---- Signature Authenticode ----

    [Theory]
    [InlineData(0u, SignatureStatus.Valid)]
    [InlineData(0x800B0100u, SignatureStatus.Unsigned)]
    [InlineData(0x800B0003u, SignatureStatus.Unsigned)]
    [InlineData(0x80096010u, SignatureStatus.TamperedOrInvalid)]
    [InlineData(0x800B010Cu, SignatureStatus.TamperedOrInvalid)]
    [InlineData(0x800B0109u, SignatureStatus.Untrusted)]
    [InlineData(0x800B0101u, SignatureStatus.Untrusted)]
    [InlineData(0x12345678u, SignatureStatus.Error)]
    public void Authenticode_result_codes_are_mapped(uint code, SignatureStatus expected)
    {
        AuthenticodeVerifier.MapResult(code).Should().Be(expected);
    }

    [Fact]
    public void Authenticode_indicators_follow_the_status()
    {
        AuthenticodeVerifier.ToIndicators(SignatureStatus.Valid).Single().Name.Should().Be("signature_valid");
        AuthenticodeVerifier.ToIndicators(SignatureStatus.Valid).Single().Weight.Should().Be(0);
        AuthenticodeVerifier.ToIndicators(SignatureStatus.TamperedOrInvalid).Single().Weight.Should().BeGreaterThan(0.5);
        AuthenticodeVerifier.ToIndicators(SignatureStatus.Untrusted).Single().Name.Should().Be("signature_untrusted");
        AuthenticodeVerifier.ToIndicators(SignatureStatus.Unsigned).Should().BeEmpty();
        AuthenticodeVerifier.ToIndicators(SignatureStatus.Error).Should().BeEmpty();
        AuthenticodeVerifier.ToIndicators(SignatureStatus.NotApplicable).Should().BeEmpty();
    }

    [Fact]
    public void Authenticode_on_a_plain_text_file_never_reports_a_valid_signature()
    {
        var path = Path.Combine(_dir, "notes.exe");
        File.WriteAllText(path, "ceci n'est pas un exécutable");

        AuthenticodeVerifier.Verify(path).Should().BeOneOf(SignatureStatus.NotApplicable, SignatureStatus.Unsigned, SignatureStatus.Error);
    }

    // ---- Mark of the Web ----

    [Fact]
    public void Mark_of_the_web_is_parsed_and_host_url_wins()
    {
        var info = MarkOfTheWeb.Parse("[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://page.example/dl\r\nHostUrl=https://cdn.example/setup.exe\r\n");

        info.ZoneId.Should().Be(3);
        info.HostUrl.Should().Be("https://cdn.example/setup.exe");
        info.ReferrerUrl.Should().Be("https://page.example/dl");
        MarkOfTheWeb.SourceUrl(info).Should().Be("https://cdn.example/setup.exe");
    }

    [Fact]
    public void Mark_of_the_web_falls_back_to_referrer_when_host_is_not_a_web_address()
    {
        var info = MarkOfTheWeb.Parse("[ZoneTransfer]\nZoneId=3\nHostUrl=about:internet\nReferrerUrl=https://page.example/dl\n");
        MarkOfTheWeb.SourceUrl(info).Should().Be("https://page.example/dl");
    }

    [Theory]
    [InlineData("")]
    [InlineData("n'importe quoi")]
    [InlineData("[ZoneTransfer]\nZoneId=abc\n")]
    public void Mark_of_the_web_garbage_gives_no_source(string content)
    {
        var info = MarkOfTheWeb.Parse(content);
        MarkOfTheWeb.SourceUrl(info).Should().BeNull();
    }

    [Fact]
    public void Mark_of_the_web_missing_on_a_plain_file_is_not_an_error()
    {
        var path = Path.Combine(_dir, "local.txt");
        File.WriteAllText(path, "x");
        MarkOfTheWeb.TryRead(path).Should().BeNull();
        MarkOfTheWeb.SourceUrl(null).Should().BeNull();
    }

    // ---- Score de source KDI ----

    [Theory]
    [InlineData("https://bit.ly/abc", "source_url_shortener")]
    [InlineData("https://user:pass@example.com/a", "source_userinfo_in_url")]
    [InlineData("https://xn--80ak6aa92e.com/a", "source_punycode")]
    [InlineData("https://example.com:8443/a", "source_nonstandard_port")]
    [InlineData("http://example.com/a", "source_non_https")]
    [InlineData("http://203.0.113.7/a", "source_ip_literal")]
    [InlineData("pas une adresse", "source_url_invalid")]
    public void Kdi_flags_risky_source_patterns(string url, string expectedReason)
    {
        KdiAnalyzer.ScoreSource(url).Reasons.Should().Contain(expectedReason);
    }

    [Fact]
    public void Kdi_clean_https_source_has_no_penalty()
    {
        var (penalty, reasons) = KdiAnalyzer.ScoreSource("https://example.com/setup.exe");
        penalty.Should().Be(0);
        reasons.Should().BeEmpty();
    }

    [Fact]
    public void Kdi_valid_signature_raises_trust_a_little_but_does_not_override_risk()
    {
        var without = KdiAnalyzer.Score(Report(0.4, "pe_rwx_section"), null);
        var with = KdiAnalyzer.Score(Report(0.4, "pe_rwx_section", "signature_valid"), null);

        with.Trust.Should().BeGreaterThan(without.Trust);
        with.Trust.Should().BeLessThan(0.8);
        with.Reasons.Should().Contain("signature_valid");
    }

    [Fact]
    public async Task Kdi_reads_source_from_request_before_anything_else()
    {
        var path = Path.Combine(_dir, "a.txt");
        File.WriteAllText(path, "bonjour");
        var kdi = new KdiAnalyzer(new StaticSandboxAnalyzer());

        var score = await kdi.ScoreAsync(new SandboxRequest(path, SourceUrl: "http://203.0.113.7/a.txt"));

        score.Reasons.Should().Contain("source_ip_literal");
    }

    // ---- Noms temporaires torrents ----

    [Fact]
    public void Torrent_client_temporary_names_are_followed_to_the_final_file()
    {
        var final = Path.Combine(_dir, "film.mkv");
        File.WriteAllText(final, "x");

        ProgressiveDownloadAnalyzer.ResolveFinalPath(final + ".!qB").Should().Be(final);
        ProgressiveDownloadAnalyzer.ResolveFinalPath(final + ".!ut").Should().Be(final);
        ProgressiveDownloadAnalyzer.ResolveFinalPath(final + ".bc!").Should().Be(final);
    }

    // ---- Backend VMware (avec un faux vmrun) ----

    private sealed class FakeVmrun : IVmrunRunner
    {
        public List<IReadOnlyList<string>> Calls { get; } = new();
        public Func<IReadOnlyList<string>, VmrunResult>? Handler { get; init; }

        public Task<VmrunResult> RunAsync(IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct)
        {
            Calls.Add(arguments);
            return Task.FromResult(Handler?.Invoke(arguments) ?? new VmrunResult(0, string.Empty));
        }

        public IEnumerable<string> Commands => Calls.Select(c => c[6]);
    }

    private static VmwareBackendOptions Options() => new()
    {
        VmxPath = @"C:\VMs\analyse\analyse.vmx",
        GuestUser = "analyste",
        GuestPassword = "secret",
        SnapshotName = "clean",
        BootAllowance = TimeSpan.FromSeconds(1)
    };

    private const string GuestResultJson =
        """{"executed":true,"timedOut":false,"spawnedProcesses":[],"filesCreatedCount":0,"droppedExecutables":[],"canaryModified":20,"runKeys":[],"scheduledTasks":[],"startupFiles":[],"network":[],"error":null}""";

    [Fact]
    public async Task Vmware_backend_runs_the_expected_sequence_and_restores_the_snapshot()
    {
        var fake = new FakeVmrun
        {
            Handler = args =>
            {
                if (args[6] == "copyFileFromGuestToHost")
                    File.WriteAllText(args[^1], GuestResultJson);
                return new VmrunResult(0, string.Empty);
            }
        };
        var backend = new VmwareBackend(Options(), fake);

        var observation = await backend.RunAsync(
            new IsolationRun(@"C:\dl\setup.exe", "sample.exe", TimeSpan.FromSeconds(30)), CancellationToken.None);

        observation.Should().NotBeNull();
        observation!.CanaryFilesModified.Should().Be(20);

        var commands = fake.Commands.ToList();
        commands.First().Should().Be("revertToSnapshot");
        commands.Should().ContainInOrder("revertToSnapshot", "start", "listProcessesInGuest", "createDirectoryInGuest",
            "copyFileFromHostToGuest", "runProgramInGuest", "copyFileFromGuestToHost", "stop", "revertToSnapshot");
        commands.Last().Should().Be("revertToSnapshot");

        var run = fake.Calls.Single(c => c[6] == "runProgramInGuest");
        run.Should().Contain("-NoShutdown");
        run.Should().Contain(@"C:\ks\in\sample.exe");
        run.Should().Contain("30");

        // Les identifiants passent comme arguments séparés, jamais concaténés dans une commande.
        fake.Calls.Should().OnlyContain(c => c[0] == "-T" && c[2] == "-gu" && c[4] == "-gp");
    }

    [Fact]
    public async Task Vmware_backend_stops_immediately_if_the_machine_cannot_start()
    {
        var fake = new FakeVmrun { Handler = args => args[6] == "start" ? new VmrunResult(1, "échec") : new VmrunResult(0, "") };
        var backend = new VmwareBackend(Options(), fake);

        var observation = await backend.RunAsync(
            new IsolationRun(@"C:\dl\setup.exe", "sample.exe", TimeSpan.FromSeconds(30)), CancellationToken.None);

        observation.Should().BeNull();
        fake.Commands.Should().NotContain("runProgramInGuest");
    }

    [Fact]
    public async Task Vmware_backend_cleans_up_even_when_the_run_fails()
    {
        var fake = new FakeVmrun { Handler = args => args[6] == "runProgramInGuest" ? new VmrunResult(1, "échec") : new VmrunResult(0, "") };
        var backend = new VmwareBackend(Options(), fake);

        var observation = await backend.RunAsync(
            new IsolationRun(@"C:\dl\setup.exe", "sample.exe", TimeSpan.FromSeconds(30)), CancellationToken.None);

        observation.Should().BeNull();
        var commands = fake.Commands.ToList();
        commands.Should().Contain("stop");
        commands.Last().Should().Be("revertToSnapshot");
    }

    [Fact]
    public async Task Vmware_backend_ignores_an_oversized_or_invalid_result()
    {
        var fake = new FakeVmrun
        {
            Handler = args =>
            {
                if (args[6] == "copyFileFromGuestToHost")
                    File.WriteAllText(args[^1], "pas du json");
                return new VmrunResult(0, string.Empty);
            }
        };
        var backend = new VmwareBackend(Options(), fake);

        var observation = await backend.RunAsync(
            new IsolationRun(@"C:\dl\setup.exe", "sample.exe", TimeSpan.FromSeconds(30)), CancellationToken.None);

        observation.Should().BeNull();
    }

    [Fact]
    public void Backend_factory_does_not_pick_vmware_without_complete_configuration()
    {
        (IsolationBackendFactory.CreateDefault(_ => null) is VmwareBackend).Should().BeFalse();

        var incomplete = IsolationBackendFactory.CreateDefault(name => name == "KEYSECURITY_VMX" ? @"C:\absent\vm.vmx" : null);
        (incomplete is VmwareBackend).Should().BeFalse();

        var missingFiles = IsolationBackendFactory.CreateDefault(name => name switch
        {
            "KEYSECURITY_VMX" => @"C:\absent\vm.vmx",
            "KEYSECURITY_VM_USER" => "u",
            "KEYSECURITY_VM_PASSWORD" => "p",
            _ => null
        });
        (missingFiles is VmwareBackend).Should().BeFalse();
    }
}
