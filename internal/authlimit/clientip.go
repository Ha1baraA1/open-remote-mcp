package authlimit

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

const maxForwardedForBytes = 8192

// TrustedProxyResolver determines the originating IP from a trusted proxy
// chain. The zero value trusts no proxy.
type TrustedProxyResolver struct {
	proxies []netip.Prefix
}

// NewTrustedProxyResolver parses and normalizes the configured trusted ranges.
func NewTrustedProxyResolver(cidrs []string) (TrustedProxyResolver, error) {
	proxies := make([]netip.Prefix, 0, len(cidrs))
	for i, cidr := range cidrs {
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil {
			return TrustedProxyResolver{}, fmt.Errorf("trusted proxy CIDR at index %d is invalid", i)
		}
		if prefix.Addr().Is4In6() && prefix.Bits() >= 96 {
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		proxies = append(proxies, prefix.Masked())
	}
	return TrustedProxyResolver{proxies: proxies}, nil
}

// PeerIP parses the direct connection address without consulting any headers.
func PeerIP(remoteAddr string) netip.Addr {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return ip.Unmap().WithZone("")
}

// IsTrusted reports whether ip belongs to a configured proxy range.
func (resolver TrustedProxyResolver) IsTrusted(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	for _, proxy := range resolver.proxies {
		if proxy.Contains(ip) {
			return true
		}
	}
	return false
}

// ClientIP walks X-Forwarded-For inward from the direct peer while each hop is
// trusted. Invalid hops end the walk at the last valid address.
func (resolver TrustedProxyResolver) ClientIP(r *http.Request) string {
	ip := PeerIP(r.RemoteAddr)
	if !ip.IsValid() {
		return "unknown"
	}
	if !resolver.IsTrusted(ip) {
		return ip.String()
	}
	values := r.Header.Values("X-Forwarded-For")
	totalBytes := len(values) - 1 // commas between header lines
	for _, value := range values {
		if len(value) > maxForwardedForBytes-totalBytes {
			return ip.String()
		}
		totalBytes += len(value)
	}
	chain := strings.Join(values, ",")
	for chain != "" && resolver.IsTrusted(ip) {
		separator := strings.LastIndexByte(chain, ',')
		hop, err := netip.ParseAddr(strings.TrimSpace(chain[separator+1:]))
		if err != nil {
			break
		}
		ip = hop.Unmap().WithZone("")
		if separator < 0 {
			break
		}
		chain = chain[:separator]
	}
	return ip.String()
}
