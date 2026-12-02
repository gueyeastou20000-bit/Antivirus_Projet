using System.Runtime.InteropServices;

namespace KeySecurityAI.Services;

public sealed class GeminiSecretStore
{
    private readonly string _path = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "KeySecurityAI", "gemini.key.dpapi");

    public string? GetKey()
    {
        var environmentKey = Environment.GetEnvironmentVariable("GEMINI_API_KEY")
            ?? Environment.GetEnvironmentVariable("GOOGLE_API_KEY");
        if (!string.IsNullOrWhiteSpace(environmentKey)) return environmentKey;
        if (!File.Exists(_path)) return null;

        try
        {
            var protectedBytes = File.ReadAllBytes(_path);
            return Unprotect(protectedBytes);
        }
        catch { return null; }
    }

    public void SaveKey(string? key)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
        if (string.IsNullOrWhiteSpace(key))
        {
            if (File.Exists(_path)) File.Delete(_path);
            return;
        }
        File.WriteAllBytes(_path, Protect(key.Trim()));
    }

    private static byte[] Protect(string value) => ProtectOrUnprotect(value, true)!;
    private static string? Unprotect(byte[] value) => ProtectOrUnprotect(value, false) as string;

    private static object? ProtectOrUnprotect(object value, bool protect)
    {
        var input = protect ? System.Text.Encoding.UTF8.GetBytes((string)value) : (byte[])value;
        var inputPtr = Marshal.AllocHGlobal(input.Length);
        Marshal.Copy(input, 0, inputPtr, input.Length);
        var inputBlob = new DataBlob { cbData = input.Length, pbData = inputPtr };
        try
        {
            var ok = protect
                ? CryptProtectData(ref inputBlob, "KeySecurityAI Gemini key", IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 0, out var output)
                : CryptUnprotectData(ref inputBlob, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 0, out output);
            if (!ok) throw new InvalidOperationException("DPAPI indisponible.");
            try
            {
                var bytes = new byte[output.cbData];
                Marshal.Copy(output.pbData, bytes, 0, bytes.Length);
                return protect ? bytes : System.Text.Encoding.UTF8.GetString(bytes);
            }
            finally { LocalFree(output.pbData); }
        }
        finally { Marshal.FreeHGlobal(inputPtr); }
    }

    [StructLayout(LayoutKind.Sequential)] private struct DataBlob { public int cbData; public IntPtr pbData; }
    [DllImport("Crypt32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool CryptProtectData(ref DataBlob dataIn, string description, IntPtr entropy, IntPtr reserved, IntPtr prompt, int flags, out DataBlob dataOut);
    [DllImport("Crypt32.dll", SetLastError = true)] private static extern bool CryptUnprotectData(ref DataBlob dataIn, IntPtr entropy, IntPtr description, IntPtr reserved, IntPtr prompt, int flags, out DataBlob dataOut);
    [DllImport("Kernel32.dll")] private static extern IntPtr LocalFree(IntPtr handle);
}
