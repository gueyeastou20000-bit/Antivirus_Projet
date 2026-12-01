namespace KeySecurity.Sandbox;

/// <summary>
/// Choisit automatiquement une technique d'isolation : Windows Sandbox si disponible,
/// sinon VMware si les variables d'environnement KEYSECURITY_VMX, KEYSECURITY_VM_USER et KEYSECURITY_VM_PASSWORD sont définies
/// (facultatives : KEYSECURITY_VM_SNAPSHOT, défaut « clean », et KEYSECURITY_VMRUN). Retourne null si rien n'est utilisable.
/// </summary>
public static class IsolationBackendFactory
{
    public static IIsolationBackend? CreateDefault(Func<string, string?>? getEnvironmentVariable = null)
    {
        if (WindowsSandboxBackend.IsAvailable)
            return new WindowsSandboxBackend();

        var get = getEnvironmentVariable ?? Environment.GetEnvironmentVariable;
        var vmx = get("KEYSECURITY_VMX");
        var user = get("KEYSECURITY_VM_USER");
        var password = get("KEYSECURITY_VM_PASSWORD");
        if (string.IsNullOrWhiteSpace(vmx) || string.IsNullOrWhiteSpace(user) || password is null)
            return null;

        var defaults = new VmwareBackendOptions { VmxPath = vmx, GuestUser = user, GuestPassword = password };
        var options = new VmwareBackendOptions
        {
            VmxPath = vmx,
            GuestUser = user,
            GuestPassword = password,
            SnapshotName = get("KEYSECURITY_VM_SNAPSHOT") is { Length: > 0 } snapshot ? snapshot : defaults.SnapshotName,
            VmrunPath = get("KEYSECURITY_VMRUN") is { Length: > 0 } vmrun ? vmrun : defaults.VmrunPath
        };
        return VmwareBackend.IsConfigured(options) ? new VmwareBackend(options) : null;
    }
}
