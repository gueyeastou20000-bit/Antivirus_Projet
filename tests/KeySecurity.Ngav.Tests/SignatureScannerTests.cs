using System.Text;
using KeySecurity.Ngav;
using Xunit;

public class SignatureScannerTests
{
    private static readonly byte[] Eicar = Encoding.ASCII.GetBytes(
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-" + "ANTIVIRUS-TEST-FILE!$H+H*");

    [Fact]
    public void Eicar_is_detected()
    {
        var result = new SignatureScanner().ScanBytes(Eicar);
        Assert.Contains(result.Signals, s => s.Name == "eicar_test_signature");
    }

    [Fact]
    public void Harmless_content_gives_no_signal()
    {
        var result = new SignatureScanner().ScanBytes(Encoding.ASCII.GetBytes("bonjour tout le monde"));
        Assert.Empty(result.Signals);
        Assert.NotNull(result.Sha256);
    }

    [Fact]
    public void Known_bad_hash_is_detected()
    {
        var data = Encoding.ASCII.GetBytes("faux malware");
        var hash = new SignatureScanner().ScanBytes(data).Sha256!;

        var scanner = new SignatureScanner([hash]);
        Assert.Contains(scanner.ScanBytes(data).Signals, s => s.Name == "known_bad_hash");
    }

    [Fact]
    public void Missing_file_does_not_crash()
    {
        var result = new SignatureScanner().ScanFile(@"C:\n\existe\pas.exe");
        Assert.Null(result.Sha256);
        Assert.Empty(result.Signals);
    }
}