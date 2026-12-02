using KeySecurity.Intelligence.Core.Abstractions;
using KeySecurity.Intelligence.SystemAudit;

namespace KeySecurity.Intelligence.SecurityResearcher.ThreatIntel;

/// <summary>
/// Fabrique d'assemblage des composants Threat Intelligence SQLite pour le périmètre M4.
/// Retourne des fournisseurs indisponibles explicites si la base locale n'existe pas ou est vide.
/// </summary>
public static class ThreatIntelProviderFactory
{
    public const string DefaultRelativeDatabasePath = @"data\ThreatIntelligence\Database\ThreatIntelligence.db";
    public const string DefaultRelativeMitreBundlePath = @"data\ThreatIntelligence\Sources\MITRE\Enterprise\Current\enterprise-attack-20.1.json";
    public const string DefaultRelativeCveExtractedPath = @"data\ThreatIntelligence\Sources\CVE\Extracted";

    public static ThreatIntelSqliteStore CreateStore(string databasePath) => new(databasePath);

    public static ThreatIntelSyncService CreateSyncService(string databasePath) =>
        new(new ThreatIntelSqliteStore(databasePath));

    public static IAttackMapper CreateAttackMapper(string databasePath)
    {
        var mapper = new SqliteAttackMapper(new ThreatIntelSqliteStore(databasePath));
        return mapper.IsConfigured ? mapper : new UnavailableAttackMapper();
    }

    public static ICveLookup CreateCveLookup(string databasePath)
    {
        var lookup = new SqliteCveLookup(new ThreatIntelSqliteStore(databasePath));
        return lookup.IsConfigured ? lookup : new UnavailableCveLookup();
    }

    public static BasicSecurityResearcher CreateResearcher(string databasePath) =>
        new(
            cveLookup: CreateCveLookup(databasePath),
            attackMapper: CreateAttackMapper(databasePath));

    public static DeterministicSystemAuditAnalyzer CreateSystemAuditAnalyzer(string databasePath) =>
        new(CreateCveLookup(databasePath));
}
