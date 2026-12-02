using System.Net;
using System.Net.Sockets;
using KeySecurity.Intelligence.Core.Models;

namespace KeySecurity.XDR.NetworkAnalysis;

public enum IpAddressClassification
{
    Invalid,
    Unspecified,
    Loopback,
    Private,
    LinkLocal,
    Multicast,
    Documentation,
    Reserved,
    Public
}

public sealed record NetworkIndicatorObservation(
    Guid EventId,
    string HostId,
    DateTimeOffset Timestamp,
    EventSource Source,
    string IndicatorKind,
    string NormalizedValue,
    int? Port = null,
    string? Protocol = null);

/// <summary>
/// Analyseur en lecture seule des indicateurs réseau normalisés contenus dans les événements.
/// Seules les adresses IP publiques routables sont retenues comme indicateurs Internet externes.
/// Ne modifie jamais le pare-feu, les interfaces réseau ou les paramètres système.
/// </summary>
public sealed class NetworkEventAnalyzer
{
    private static readonly string[] IpPropertyKeys =
        ["RemoteIp", "DestinationIp", "DstIp", "PeerIp"];

    private static readonly string[] DomainPropertyKeys =
        ["RemoteDomain", "Domain", "QueryName", "DestinationDomain", "HostHeader"];

    public IReadOnlyList<NetworkIndicatorObservation> ExtractIndicators(
        SecurityEvent securityEvent)
    {
        ArgumentNullException.ThrowIfNull(securityEvent);

        if (securityEvent.Properties is null || securityEvent.Properties.Count == 0)
            return Array.Empty<NetworkIndicatorObservation>();

        var results = new List<NetworkIndicatorObservation>();
        var port = ExtractPort(securityEvent.Properties);
        securityEvent.Properties.TryGetValue("Protocol", out var protocol);

        foreach (var key in IpPropertyKeys)
        {
            if (securityEvent.Properties.TryGetValue(key, out var rawIp) &&
                TryNormalizePublicIp(rawIp, out var normalizedIp))
            {
                results.Add(new NetworkIndicatorObservation(
                    securityEvent.EventId,
                    securityEvent.HostId.Trim().ToUpperInvariant(),
                    securityEvent.Timestamp.ToUniversalTime(),
                    securityEvent.Source,
                    "RemoteIp",
                    normalizedIp,
                    port,
                    protocol?.Trim().ToUpperInvariant()));
                break;
            }
        }

        foreach (var key in DomainPropertyKeys)
        {
            if (securityEvent.Properties.TryGetValue(key, out var rawDomain) &&
                TryNormalizeDomain(rawDomain, out var normalizedDomain))
            {
                results.Add(new NetworkIndicatorObservation(
                    securityEvent.EventId,
                    securityEvent.HostId.Trim().ToUpperInvariant(),
                    securityEvent.Timestamp.ToUniversalTime(),
                    securityEvent.Source,
                    "RemoteDomain",
                    normalizedDomain,
                    port,
                    protocol?.Trim().ToUpperInvariant()));
                break;
            }
        }

        return results;
    }

    public IpAddressClassification ClassifyIpAddress(string? rawIp)
    {
        if (string.IsNullOrWhiteSpace(rawIp))
            return IpAddressClassification.Invalid;

        if (!IPAddress.TryParse(rawIp.Trim(), out var parsed))
            return IpAddressClassification.Invalid;

        return ClassifyParsedIp(parsed);
    }

    public bool TryNormalizePublicIp(string? rawIp, out string normalizedIp)
    {
        normalizedIp = string.Empty;
        if (string.IsNullOrWhiteSpace(rawIp))
            return false;

        if (!IPAddress.TryParse(rawIp.Trim(), out var parsed))
            return false;

        if (ClassifyParsedIp(parsed) != IpAddressClassification.Public)
            return false;

        normalizedIp = parsed.IsIPv4MappedToIPv6
            ? parsed.MapToIPv4().ToString()
            : parsed.ToString();
        return true;
    }

    private static IpAddressClassification ClassifyParsedIp(IPAddress parsed)
    {
        if (parsed.IsIPv4MappedToIPv6)
            return ClassifyIPv4(parsed.MapToIPv4());

        return parsed.AddressFamily switch
        {
            AddressFamily.InterNetwork => ClassifyIPv4(parsed),
            AddressFamily.InterNetworkV6 => ClassifyIPv6(parsed),
            _ => IpAddressClassification.Invalid
        };
    }

    private static IpAddressClassification ClassifyIPv4(IPAddress ipv4)
    {
        Span<byte> b = stackalloc byte[4];
        if (!ipv4.TryWriteBytes(b, out var written) || written != 4)
            return IpAddressClassification.Invalid;

        // 0.0.0.0/8 (This host on this network / Unspecified)
        if (b[0] == 0)
            return IpAddressClassification.Unspecified;

        // 127.0.0.0/8 (Loopback)
        if (b[0] == 127)
            return IpAddressClassification.Loopback;

        // 169.254.0.0/16 (Link-Local)
        if (b[0] == 169 && b[1] == 254)
            return IpAddressClassification.LinkLocal;

        // RFC 1918 Private + RFC 6598 Shared Address Space (100.64.0.0/10)
        if (b[0] == 10 ||
            (b[0] == 172 && b[1] >= 16 && b[1] <= 31) ||
            (b[0] == 192 && b[1] == 168) ||
            (b[0] == 100 && b[1] >= 64 && b[1] <= 127))
        {
            return IpAddressClassification.Private;
        }

        // RFC 5737 Documentation ranges: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
        if ((b[0] == 192 && b[1] == 0 && b[2] == 2) ||
            (b[0] == 198 && b[1] == 51 && b[2] == 100) ||
            (b[0] == 203 && b[1] == 0 && b[2] == 113))
        {
            return IpAddressClassification.Documentation;
        }

        // 224.0.0.0/4 (Multicast)
        if (b[0] >= 224 && b[0] <= 239)
            return IpAddressClassification.Multicast;

        // Reserved / Protocol assignments / Benchmarking / 6to4 relay / Future use (240.0.0.0/4 incl. 255.255.255.255)
        if ((b[0] == 192 && b[1] == 0 && b[2] == 0) ||
            (b[0] == 192 && b[1] == 88 && b[2] == 99) ||
            (b[0] == 198 && (b[1] == 18 || b[1] == 19)) ||
            b[0] >= 240)
        {
            return IpAddressClassification.Reserved;
        }

        return IpAddressClassification.Public;
    }

    private static IpAddressClassification ClassifyIPv6(IPAddress ipv6)
    {
        Span<byte> b = stackalloc byte[16];
        if (!ipv6.TryWriteBytes(b, out var written) || written != 16)
            return IpAddressClassification.Invalid;

        if (ipv6.Equals(IPAddress.IPv6Any))
            return IpAddressClassification.Unspecified;

        if (IPAddress.IsLoopback(ipv6))
            return IpAddressClassification.Loopback;

        if (ipv6.IsIPv6LinkLocal)
            return IpAddressClassification.LinkLocal;

        if (ipv6.IsIPv6Multicast)
            return IpAddressClassification.Multicast;

        // fc00::/7 (Unique Local Addresses) & fec0::/10 (deprecated Site-Local)
        if ((b[0] & 0xFE) == 0xFC || ipv6.IsIPv6SiteLocal)
            return IpAddressClassification.Private;

        // RFC 3849 (2001:db8::/32) & RFC 9637 (3fff::/20) Documentation ranges
        if ((b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0D && b[3] == 0xB8) ||
            (b[0] == 0x3F && b[1] == 0xFF && (b[2] & 0xF0) == 0x00))
        {
            return IpAddressClassification.Documentation;
        }

        // Discard-only 100::/64 (RFC 6666), NAT64 64:ff9b::/96 & 64:ff9b:1::/48,
        // Benchmarking 2001:2::/48, ORCHID 2001:10::/28 & 2001:20::/28,
        // Teredo 2001:0000::/32, ou tout préfixe hors Global Unicast 2000::/3
        var isGlobalUnicast = (b[0] & 0xE0) == 0x20;
        if (!isGlobalUnicast)
            return IpAddressClassification.Reserved;

        if (b[0] == 0x20 && b[1] == 0x01 &&
            ((b[2] == 0x00 && b[3] == 0x00) || // 2001::/32 Teredo
             (b[2] == 0x00 && b[3] == 0x02 && b[4] == 0x00 && b[5] == 0x00) || // 2001:2::/48 Benchmarking
             ((b[2] & 0xF0) == 0x10) || // 2001:10::/28 ORCHID
             ((b[2] & 0xF0) == 0x20)))  // 2001:20::/28 ORCHIDv2
        {
            return IpAddressClassification.Reserved;
        }

        return IpAddressClassification.Public;
    }

    private static int? ExtractPort(IReadOnlyDictionary<string, string> properties)
    {
        foreach (var key in new[] { "RemotePort", "DestinationPort", "DstPort", "Port" })
        {
            if (properties.TryGetValue(key, out var raw) &&
                int.TryParse(raw, out var port) &&
                port is > 0 and <= 65535)
            {
                return port;
            }
        }

        return null;
    }

    private static bool TryNormalizeDomain(string? rawDomain, out string normalizedDomain)
    {
        normalizedDomain = string.Empty;
        if (string.IsNullOrWhiteSpace(rawDomain))
            return false;

        var candidate = rawDomain.Trim().TrimEnd('.').ToLowerInvariant();
        if (candidate is "localhost" or "localhost.localdomain" || !candidate.Contains('.'))
            return false;

        if (IPAddress.TryParse(candidate, out _))
            return false;

        normalizedDomain = candidate;
        return true;
    }
}
