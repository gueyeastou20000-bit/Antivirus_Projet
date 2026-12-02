using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using KeySecurity.Contracts.Sandbox;

namespace KeySecurity.Sandbox;

public enum SignatureStatus
{
    /// <summary>Plateforme sans Authenticode.</summary>
    NotApplicable,
    /// <summary>Aucune signature intégrée au fichier. Les fichiers système Windows sont signés par catalogue et apparaissent ici : ce n'est pas un indice.</summary>
    Unsigned,
    /// <summary>Signature intégrée valide, chaîne de certificats approuvée.</summary>
    Valid,
    /// <summary>Signature présente mais invalide : fichier modifié après signature, ou certificat révoqué.</summary>
    TamperedOrInvalid,
    /// <summary>Signature présente mais éditeur non approuvé, certificat expiré ou chaîne incomplète.</summary>
    Untrusted,
    /// <summary>Vérification impossible.</summary>
    Error
}

/// <summary>Vérification Authenticode via WinVerifyTrust (Windows seulement), sans accès réseau.</summary>
public static class AuthenticodeVerifier
{
    private static readonly Guid GenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    public static SignatureStatus Verify(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        if (!OperatingSystem.IsWindows())
            return SignatureStatus.NotApplicable;
        try
        {
            return VerifyOnWindows(path);
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or ArgumentException)
        {
            return SignatureStatus.Error;
        }
    }

    /// <summary>Traduit un code retour WinVerifyTrust.</summary>
    public static SignatureStatus MapResult(uint code) => code switch
    {
        0 => SignatureStatus.Valid,
        0x800B0100 => SignatureStatus.Unsigned,          // TRUST_E_NOSIGNATURE
        0x800B0003 => SignatureStatus.Unsigned,          // TRUST_E_SUBJECT_FORM_UNKNOWN (pas un format signable)
        0x80096010 => SignatureStatus.TamperedOrInvalid, // TRUST_E_BAD_DIGEST
        0x800B010C => SignatureStatus.TamperedOrInvalid, // CERT_E_REVOKED
        0x800B0109 => SignatureStatus.Untrusted,         // CERT_E_UNTRUSTEDROOT
        0x800B010A => SignatureStatus.Untrusted,         // CERT_E_CHAINING
        0x800B0101 => SignatureStatus.Untrusted,         // CERT_E_EXPIRED
        0x800B0004 => SignatureStatus.Untrusted,         // TRUST_E_SUBJECT_NOT_TRUSTED
        _ => SignatureStatus.Error
    };

    public static IReadOnlyList<SandboxIndicator> ToIndicators(SignatureStatus status) => status switch
    {
        SignatureStatus.Valid => new[] { new SandboxIndicator("signature_valid", 0.0, "Signature Authenticode valide et approuvée.") },
        SignatureStatus.TamperedOrInvalid => new[]
        {
            new SandboxIndicator("signature_invalid", 0.60, "Signature présente mais invalide : fichier modifié après signature ou certificat révoqué.")
        },
        SignatureStatus.Untrusted => new[]
        {
            new SandboxIndicator("signature_untrusted", 0.15, "Signature présente mais éditeur non approuvé, expiré ou chaîne incomplète.")
        },
        _ => Array.Empty<SandboxIndicator>()
    };

    [SupportedOSPlatform("windows")]
    private static SignatureStatus VerifyOnWindows(string path)
    {
        var pathPointer = IntPtr.Zero;
        var fileInfoPointer = IntPtr.Zero;
        try
        {
            pathPointer = Marshal.StringToCoTaskMemUni(path);
            var fileInfo = new WinTrustFileInfo
            {
                cbStruct = (uint)Marshal.SizeOf<WinTrustFileInfo>(),
                pcwszFilePath = pathPointer
            };
            fileInfoPointer = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustFileInfo>());
            Marshal.StructureToPtr(fileInfo, fileInfoPointer, false);

            var data = new WinTrustData
            {
                cbStruct = (uint)Marshal.SizeOf<WinTrustData>(),
                dwUIChoice = 2,              // WTD_UI_NONE
                fdwRevocationChecks = 0,     // WTD_REVOKE_NONE
                dwUnionChoice = 1,           // WTD_CHOICE_FILE
                pFile = fileInfoPointer,
                dwStateAction = 1,           // WTD_STATEACTION_VERIFY
                dwProvFlags = 0x1000         // WTD_CACHE_ONLY_URL_RETRIEVAL : pas d'accès réseau
            };

            var noWindow = new IntPtr(-1);
            var result = WinVerifyTrust(noWindow, GenericVerifyV2, ref data);

            data.dwStateAction = 2;          // WTD_STATEACTION_CLOSE
            WinVerifyTrust(noWindow, GenericVerifyV2, ref data);

            return MapResult(unchecked((uint)result));
        }
        finally
        {
            if (fileInfoPointer != IntPtr.Zero)
                Marshal.FreeHGlobal(fileInfoPointer);
            if (pathPointer != IntPtr.Zero)
                Marshal.FreeCoTaskMem(pathPointer);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustFileInfo
    {
        public uint cbStruct;
        public IntPtr pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustData
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pFile;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern int WinVerifyTrust(
        IntPtr hwnd,
        [MarshalAs(UnmanagedType.LPStruct)] Guid pgActionID,
        ref WinTrustData pWVTData);
}
