using System.Text;
using FluentAssertions;
using KeySecurity.Contracts.Sandbox;
using KeySecurity.Sandbox;

namespace KeySecurity.Sandbox.Tests;

public sealed class CachingSandboxAnalyzerTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("keysecurity-cache-").FullName;

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
    }

    private string Write(string name, string content)
    {
        var path = Path.Combine(_dir, name);
        File.WriteAllText(path, content, Encoding.UTF8);
        return path;
    }

    private sealed class FakeAnalyzer : ISandboxAnalyzer
    {
        private int _calls;
        private int _current;
        private int _maxConcurrent;

        public TimeSpan Delay { get; init; } = TimeSpan.Zero;
        public int FailFirstCalls { get; init; }
        public int Calls => Volatile.Read(ref _calls);
        public int MaxConcurrent => Volatile.Read(ref _maxConcurrent);

        public async Task<SandboxReport> AnalyzeAsync(SandboxRequest request, CancellationToken ct = default)
        {
            var call = Interlocked.Increment(ref _calls);
            var now = Interlocked.Increment(ref _current);
            int seen;
            while (now > (seen = Volatile.Read(ref _maxConcurrent)))
                Interlocked.CompareExchange(ref _maxConcurrent, now, seen);
            try
            {
                if (Delay > TimeSpan.Zero)
                    await Task.Delay(Delay, ct);
                if (call <= FailFirstCalls)
                    throw new IOException("échec simulé");
                var verdict = new SandboxVerdict(new string('a', 64), SandboxVerdictKind.Benign, 0.6,
                    SandboxAnalysisMode.StaticOnly, DateTimeOffset.UtcNow);
                return new SandboxReport(verdict, Path.GetFileName(request.FilePath), 1, "Unknown", 0, 0,
                    Array.Empty<SandboxIndicator>(), "test");
            }
            finally
            {
                Interlocked.Decrement(ref _current);
            }
        }
    }

    [Fact]
    public async Task Same_unchanged_file_is_analyzed_once()
    {
        var inner = new FakeAnalyzer();
        using var cache = new CachingSandboxAnalyzer(inner);
        var request = new SandboxRequest(Write("a.txt", "bonjour"));

        var first = await cache.AnalyzeAsync(request);
        var second = await cache.AnalyzeAsync(request);

        inner.Calls.Should().Be(1);
        second.Should().BeSameAs(first);
    }

    [Fact]
    public async Task Modified_file_is_analyzed_again()
    {
        var inner = new FakeAnalyzer();
        using var cache = new CachingSandboxAnalyzer(inner);
        var path = Write("a.txt", "bonjour");

        await cache.AnalyzeAsync(new SandboxRequest(path));
        File.WriteAllText(path, "bonjour, contenu plus long qu'avant");
        await cache.AnalyzeAsync(new SandboxRequest(path));

        inner.Calls.Should().Be(2);
    }

    [Fact]
    public async Task Simultaneous_requests_for_same_file_share_one_analysis()
    {
        var inner = new FakeAnalyzer { Delay = TimeSpan.FromMilliseconds(150) };
        using var cache = new CachingSandboxAnalyzer(inner);
        var request = new SandboxRequest(Write("a.txt", "bonjour"));

        var results = await Task.WhenAll(Enumerable.Range(0, 10).Select(_ => cache.AnalyzeAsync(request)));

        inner.Calls.Should().Be(1);
        results.Should().OnlyContain(r => ReferenceEquals(r, results[0]));
    }

    [Fact]
    public async Task Expired_entry_is_analyzed_again()
    {
        var inner = new FakeAnalyzer();
        var now = new DateTimeOffset(2026, 12, 1, 10, 0, 0, TimeSpan.Zero);
        using var cache = new CachingSandboxAnalyzer(inner,
            new CachingSandboxOptions { TimeToLive = TimeSpan.FromMinutes(1) }, () => now);
        var request = new SandboxRequest(Write("a.txt", "bonjour"));

        await cache.AnalyzeAsync(request);
        now = now.AddMinutes(2);
        await cache.AnalyzeAsync(request);

        inner.Calls.Should().Be(2);
    }

    [Fact]
    public async Task Failure_is_not_cached()
    {
        var inner = new FakeAnalyzer { FailFirstCalls = 1 };
        using var cache = new CachingSandboxAnalyzer(inner);
        var request = new SandboxRequest(Write("a.txt", "bonjour"));

        var firstAttempt = () => cache.AnalyzeAsync(request);
        await firstAttempt.Should().ThrowAsync<IOException>();

        var report = await cache.AnalyzeAsync(request);
        report.Verdict.Kind.Should().Be(SandboxVerdictKind.Benign);
        inner.Calls.Should().Be(2);
    }

    [Fact]
    public async Task Concurrent_analyses_never_exceed_the_limit()
    {
        var inner = new FakeAnalyzer { Delay = TimeSpan.FromMilliseconds(60) };
        using var cache = new CachingSandboxAnalyzer(inner, new CachingSandboxOptions { MaxConcurrentAnalyses = 2 });

        var requests = Enumerable.Range(0, 8)
            .Select(i => new SandboxRequest(Write($"f{i}.txt", $"contenu {i}")))
            .ToList();
        await Task.WhenAll(requests.Select(r => cache.AnalyzeAsync(r)));

        inner.Calls.Should().Be(8);
        inner.MaxConcurrent.Should().BeLessThanOrEqualTo(2);
    }

    [Fact]
    public async Task Cache_size_stays_bounded()
    {
        var inner = new FakeAnalyzer();
        using var cache = new CachingSandboxAnalyzer(inner, new CachingSandboxOptions { MaxEntries = 3 });

        for (var i = 0; i < 6; i++)
            await cache.AnalyzeAsync(new SandboxRequest(Write($"f{i}.txt", $"contenu {i}")));

        cache.CachedCount.Should().BeLessThanOrEqualTo(3);
    }

    [Fact]
    public async Task Cancelled_caller_does_not_cancel_the_shared_analysis()
    {
        var inner = new FakeAnalyzer { Delay = TimeSpan.FromMilliseconds(150) };
        using var cache = new CachingSandboxAnalyzer(inner);
        var request = new SandboxRequest(Write("a.txt", "bonjour"));

        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(20));
        var cancelled = () => cache.AnalyzeAsync(request, cts.Token);
        await cancelled.Should().ThrowAsync<OperationCanceledException>();

        var report = await cache.AnalyzeAsync(request);
        report.Verdict.Kind.Should().Be(SandboxVerdictKind.Benign);
        inner.Calls.Should().Be(1);
    }

    [Fact]
    public async Task Missing_file_throws()
    {
        using var cache = new CachingSandboxAnalyzer(new FakeAnalyzer());
        var act = () => cache.AnalyzeAsync(new SandboxRequest(Path.Combine(_dir, "absent.bin")));
        await act.Should().ThrowAsync<FileNotFoundException>();
    }
}
