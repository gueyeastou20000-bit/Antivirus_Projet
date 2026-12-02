using System.IO.Compression;
using System.Text;
using KeySecurity.Contracts.Bus;
using KeySecurity.Contracts.Events;
using KeySecurity.Core.Bus;
using KeySecurity.Sandbox;

// Démonstrateur M3 : quatre « téléchargements » simulés passent par le bus, le KDI progressif et l'analyseur statique.
// Aucun code malveillant : le seul fichier « dangereux » est la chaîne de test EICAR, inoffensive.
// Si l'antivirus de la machine supprime le fichier EICAR, la démo affichera « abandoned / file_removed » pour lui.

const int ExpectedFinals = 4;
var workDir = Directory.CreateTempSubdirectory("keysecurity-demo-").FullName;

var bus = new InMemoryEventBus();
using var analyzer = new CachingSandboxAnalyzer(new StaticSandboxAnalyzer());
var progressive = new ProgressiveDownloadAnalyzer(analyzer, new ProgressiveDownloadOptions
{
    PollInterval = TimeSpan.FromMilliseconds(100),
    StableFor = TimeSpan.FromSeconds(1),
    MaxWait = TimeSpan.FromSeconds(30)
});
await using var subscriber = new SandboxBusSubscriber(bus, analyzer, progressive);
await subscriber.StartAsync();

var settled = 0;
var allSettled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
using var listener = await bus.SubscribeAsync(
    new EventFilter(SourceModules: new HashSet<string> { SandboxEventFactory.ModuleName }),
    evt =>
    {
        Print(evt);
        var phase = evt.Metadata.GetValueOrDefault("phase");
        if ((phase == "final" || phase == "abandoned") && Interlocked.Increment(ref settled) == ExpectedFinals)
            allSettled.TrySetResult();
        return ValueTask.CompletedTask;
    });

Console.WriteLine($"Dossier de travail : {workDir}");
Console.WriteLine("Lancement de 4 téléchargements simulés...\n");

var notes = Encoding.UTF8.GetBytes(string.Join('\n', Enumerable.Range(1, 40).Select(i => $"ligne {i} du compte rendu")));
var fakeInvoice = new byte[4096];
var eicar = Encoding.ASCII.GetBytes(string.Concat("X5O!P%@AP[4\\PZX54(P^)7CC)7}$", "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!", "$H+H*"));

await Task.WhenAll(
    DownloadAsync("compte-rendu.txt", notes, "https://example.com/compte-rendu.txt"),
    DownloadAsync("facture.pdf.exe", fakeInvoice, "http://203.0.113.7/facture.pdf.exe"),
    DownloadAsync("eicar.com", eicar, "https://example.com/test"),
    DownloadAsync("outils.zip", BuildZip(), "https://example.com/outils.zip"));

try
{
    await allSettled.Task.WaitAsync(TimeSpan.FromSeconds(60));
}
catch (TimeoutException)
{
    Console.WriteLine("\nDélai dépassé : certains téléchargements n'ont pas produit de verdict final.");
}

Console.WriteLine("\nFin de la démonstration.");
try { Directory.Delete(workDir, recursive: true); } catch (IOException) { }

// ---------------------------------------------------------------------------------------------

async Task DownloadAsync(string fileName, byte[] content, string sourceUrl)
{
    var path = Path.Combine(workDir, fileName);

    // M1 annonce le téléchargement dès qu'il commence : le fichier n'existe pas encore ou est vide.
    await bus.PublishAsync(new SecurityEvent
    {
        Id = Guid.NewGuid(),
        Timestamp = DateTimeOffset.UtcNow,
        Category = EventCategory.Download,
        Type = EventType.Created,
        Severity = SeverityLevel.Info,
        SourceModule = "demo-m1",
        Host = Environment.MachineName,
        Actor = new Actor("navigateur-simule", Environment.ProcessId, null, null),
        Target = new Target(path, null, null, null),
        Metadata = new Dictionary<string, string> { ["source_url"] = sourceUrl },
        CorrelationId = fileName
    });

    // Écriture par morceaux, comme un vrai téléchargement.
    await using var stream = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.Read);
    foreach (var chunk in content.Chunk(Math.Max(1, content.Length / 4)))
    {
        await stream.WriteAsync(chunk);
        await stream.FlushAsync();
        await Task.Delay(400);
    }
}

byte[] BuildZip()
{
    using var memory = new MemoryStream();
    using (var zip = new ZipArchive(memory, ZipArchiveMode.Create, leaveOpen: true))
    {
        foreach (var (name, text) in new[] { ("docs/lisez-moi.txt", "bonjour"), ("installer.exe", "contenu fictif") })
        {
            using var writer = new StreamWriter(zip.CreateEntry(name).Open());
            writer.Write(text);
        }
    }
    return memory.ToArray();
}

void Print(SecurityEvent evt)
{
    var meta = evt.Metadata;
    var phase = meta.GetValueOrDefault("phase", "-");
    Console.ForegroundColor = evt.Severity switch
    {
        SeverityLevel.Critical => ConsoleColor.Red,
        SeverityLevel.High => ConsoleColor.Red,
        SeverityLevel.Medium => ConsoleColor.Yellow,
        SeverityLevel.Low => ConsoleColor.DarkYellow,
        _ => ConsoleColor.Green
    };
    Console.WriteLine($"[{evt.Severity,-8}] {Path.GetFileName(evt.Target.Path),-18} phase={phase,-13} verdict={meta.GetValueOrDefault("verdict", "?"),-10}" +
                      $" risque={meta.GetValueOrDefault("risk_score", "?")}");
    Console.ResetColor();
    Console.WriteLine($"             indicateurs : {meta.GetValueOrDefault("indicators", "")}");
    if (meta.TryGetValue("kdi_trust", out var trust))
        Console.WriteLine($"             confiance KDI : {trust}  ({meta.GetValueOrDefault("kdi_reasons", "")})");
    if (meta.TryGetValue("reason", out var reason))
        Console.WriteLine($"             raison : {reason}");
    Console.WriteLine();
}
