// Package egress shares destination checks between settings and guarded HTTP dialing.
package egress

import (
	"errors"
	"net/netip"
)

var (
	// Approval transports report the failure category without the destination.
	ErrConnection = errors.New("upstream connection failed")
	ErrTLS        = errors.New("upstream TLS failed")

	metadataIPv6 = netip.MustParsePrefix("fd00:ec2::/32")
	metadataIPv4 = netip.MustParseAddr("100.100.100.200")
	carrierNAT   = netip.MustParsePrefix("100.64.0.0/10")
)

// MetadataHost accepts a canonical DNS name without a trailing dot.
func MetadataHost(host string) bool {
	return host == "metadata.google.internal" || host == "metadata.azure.internal" || host == "metadata"
}

// BlockedIP excludes metadata endpoints even on networks that permit private gateways.
// Callers unmap IPv4-mapped IPv6 addresses before applying the IP rules.
func BlockedIP(ip netip.Addr) bool {
	return !ip.IsValid() || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() ||
		ip.IsLinkLocalUnicast() || ip == metadataIPv4 || metadataIPv6.Contains(ip)
}

func PrivateIP(ip netip.Addr) bool {
	return ip.IsPrivate() || ip.IsLoopback() || carrierNAT.Contains(ip)
}
