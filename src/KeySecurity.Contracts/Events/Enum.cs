namespace KeySecurity.Contracts.Events ;

public enum EventCategory { Process, File, Network, Download, Auth, Registry, System, User }
public enum EventType { Created, Modified, Deleted, Executed, Connected, Opened, Detected,  }
public enum SeverityLevel { Info, Low, Medium, High, Critical }

public enum ActionKind
{
SuspendProcess, QuarantineFile, BlockNetworkConnection, DisableService,
DeleteFile, ModifyRegistry, RemoveStartupEntry,
ModifySystemFile, RepairSoftware, RestoreFromBackup
}

public enum ActionRisk { Auto, Supervised, Forbidden }
public enum DecisionOutcome { Executed, PendingUserConfirmation, Denied, Failed }