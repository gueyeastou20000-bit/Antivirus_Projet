using System.Security.Cryptography;
using KeySecurity.Ngav;
using Xunit;

public class StaticAnalyzerTests
{
    [Fact]
    public void Entropy_of_identical_bytes_is_zero()
    {
        Assert.Equal(0, StaticAnalyzer.ShannonEntropy(new byte[1000]));
    }

    [Fact]
    public void Entropy_of_two_equal_values_is_one()
    {
        var data = new byte[1000];
        for (var i = 0; i < data.Length; i++) data[i] = (byte)(i % 2);
        Assert.Equal(1.0, StaticAnalyzer.ShannonEntropy(data), 3);
    }

    [Fact]
    public void Entropy_of_random_bytes_is_high()
    {
        var data = RandomNumberGenerator.GetBytes(65536);
        Assert.True(StaticAnalyzer.ShannonEntropy(data) > 7.9);
    }

    [Fact]
    public void Non_pe_file_gives_no_signal()
    {
        var data = "bonjour tout le monde"u8.ToArray();
        Assert.Empty(StaticAnalyzer.Analyze(data));
    }

    [Fact]
    public void Truncated_pe_is_flagged_as_malformed_and_does_not_crash()
    {
        var data = "MZ cet en-tete est tronque"u8.ToArray();
        var signals = StaticAnalyzer.Analyze(data);
        Assert.Contains(signals, s => s.Name == "malformed_pe");
    }

    [Fact]
    public void Normal_dotnet_assembly_is_not_flagged_as_suspicious()
    {
        // Une DLL .NET normale est un vrai fichier PE : parfait pour tester sans danger
        var path = typeof(SignatureScanner).Assembly.Location;
        var signals = StaticAnalyzer.Analyze(File.ReadAllBytes(path));

        Assert.DoesNotContain(signals, s => s.Name == "malformed_pe");
        Assert.DoesNotContain(signals, s => s.Name == "writable_executable_section");
        Assert.DoesNotContain(signals, s => s.Name == "known_packer_section");
    }
}