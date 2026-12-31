package oidc

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/idna"

	"github.com/Ha1baraA1/open-remote-mcp/internal/egress"
)

const (
	maxProviderResponse = 1 << 20
	maxMetadataResponse = 5 << 10
	providerTimeout     = 10 * time.Second
	maxDialAddresses    = 8
	localAddressTTL     = 30 * time.Second
)

var (
	errUnsafeEndpoint      = errors.New("oidc: unsafe endpoint")
	errEndpointUnavailable = errors.New("endpoint unavailable")
)

// guardedClient checks both the names advertised by discovery and the IPs used
// for every connection. It never consults environment proxy settings.
type guardedClient struct {
	client         *http.Client
	allowPrivate   bool
	approval       bool
	publicMetadata bool
	origins        []protectedEndpoint
	lookup         func(context.Context, string) ([]netip.Addr, error)
	locals         func() map[netip.Addr]bool
	dial           func(context.Context, string, string) (net.Conn, error)

	mu        sync.RWMutex
	listeners []protectedEndpoint
	transport *http.Transport
}

type protectedEndpoint struct {
	host string
	port string
}

// NewPublicMetadataClient fetches bounded HTTPS documents from public addresses.
func NewPublicMetadataClient(origins []string) *http.Client {
	g := newGuardedClient(false, nil, origins)
	g.publicMetadata = true
	g.transport.MaxResponseHeaderBytes = 32 << 10
	return g.client
}

// NewApprovalClient permits explicit HTTP only when every resolved and dialed
// address is private. The Hub supplies the approval deadline.
func NewApprovalClient(origins []string) (*http.Client, func([]string)) {
	g := newGuardedClient(true, nil, origins)
	g.approval = true
	g.client.Timeout = 0
	g.transport.ResponseHeaderTimeout = 0
	g.transport.MaxResponseHeaderBytes = 32 << 10
	return g.client, g.setProtectedListeners
}

// IsUnsafeEndpoint reports a transport policy rejection.
func IsUnsafeEndpoint(err error) bool {
	return errors.Is(err, errUnsafeEndpoint)
}

func newGuardedClient(allowPrivate bool, addresses, origins []string) *guardedClient {
	g := &guardedClient{
		allowPrivate: allowPrivate,
		origins:      protectedEndpoints(origins, true),
		listeners:    protectedEndpoints(addresses, false),
	}
	g.lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	}
	g.locals = localAddresses
	dialer := &net.Dialer{KeepAlive: 30 * time.Second}
	g.dial = dialer.DialContext
	g.transport = &http.Transport{
		Proxy:                 nil,
		DialContext:           g.dialContext,
		ForceAttemptHTTP2:     false,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: providerTimeout,
		IdleConnTimeout:       30 * time.Second,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   2,
	}
	g.client = &http.Client{
		Transport: g,
		Timeout:   providerTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return g
}

func (g *guardedClient) endpointUnavailable() error {
	if g.approval {
		return egress.ErrConnection
	}
	if g.publicMetadata {
		return errEndpointUnavailable
	}
	return errUnsafeEndpoint
}

func protectedEndpoints(values []string, origin bool) []protectedEndpoint {
	endpoints := make([]protectedEndpoint, 0, len(values))
	for _, raw := range values {
		if endpoint, ok := parseProtectedEndpoint(raw, origin); ok {
			endpoints = append(endpoints, endpoint)
		}
	}
	return endpoints
}

func (g *guardedClient) setProtectedListeners(addresses []string) {
	listeners := protectedEndpoints(addresses, false)
	// New requests need a fresh pool so they cannot reuse connections from
	// before the listener addresses were known.
	g.mu.Lock()
	previous := g.transport
	g.listeners, g.transport = listeners, previous.Clone()
	g.mu.Unlock()
	previous.CloseIdleConnections()
}

func endpointPort(u *url.URL) string {
	if port := u.Port(); port != "" {
		return port
	}
	if u.Scheme == "https" {
		return "443"
	}
	return "80"
}

func canonicalPort(port string) string {
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return ""
	}
	return strconv.Itoa(n)
}

func parseProtectedEndpoint(raw string, origin bool) (protectedEndpoint, bool) {
	var host, port string
	if origin {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") {
			return protectedEndpoint{}, false
		}
		host, port = u.Hostname(), endpointPort(u)
	} else {
		var err error
		host, port, err = net.SplitHostPort(raw)
		if err != nil {
			return protectedEndpoint{}, false
		}
	}
	if port = canonicalPort(port); port == "" {
		return protectedEndpoint{}, false
	}
	if host != "" {
		// Be conservative with configured protected names: even a malformed
		// trailing-dot spelling must protect the corresponding DNS name.
		host = strings.TrimRight(host, ".\u3002\uff0e\uff61")
		var err error
		host, err = canonicalHost(host)
		if err != nil {
			return protectedEndpoint{}, false
		}
	}
	return protectedEndpoint{host: host, port: port}, true
}

func normalizeHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

func canonicalHost(host string) (string, error) {
	// IDNA maps these Unicode separators to dots. Reject repeated trailing
	// separators before any are trimmed so protected hosts cannot be bypassed.
	withoutTrailingDots := strings.TrimRight(host, ".\u3002\uff0e\uff61")
	if utf8.RuneCountInString(host[len(withoutTrailingDots):]) > 1 {
		return "", errUnsafeEndpoint
	}
	host = normalizeHost(host)
	if host == "" {
		return "", errUnsafeEndpoint
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap().String(), nil
	}
	// net/http leaves ASCII hostnames unchanged, including private DNS aliases.
	if strings.IndexFunc(host, func(r rune) bool { return r > unicode.MaxASCII }) == -1 {
		return host, nil
	}
	host, err := idna.Lookup.ToASCII(host)
	if err != nil || host == "" || strings.HasSuffix(host, "..") {
		return "", errUnsafeEndpoint
	}
	host = normalizeHost(host)
	if host == "" {
		return "", errUnsafeEndpoint
	}
	return host, nil
}

func (g *guardedClient) protectedListeners() []protectedEndpoint {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.listeners
}

func (g *guardedClient) isProtectedHost(host, port string, listeners []protectedEndpoint) bool {
	endpoint := protectedEndpoint{host: host, port: port}
	return host != "" && (slices.Contains(listeners, endpoint) || slices.Contains(g.origins, endpoint))
}

func (g *guardedClient) isBlockedHost(host string) bool {
	return egress.MetadataHost(host) || !g.allowPrivate && (host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".metadata.google.internal"))
}

// rejectLiteralURL makes known local listeners and metadata endpoints invalid
// even for an offline save. Hostnames still receive full DNS checks at use.
func (g *guardedClient) rejectLiteralURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return true
	}
	host, err := canonicalHost(u.Hostname())
	port := canonicalPort(endpointPort(u))
	if err != nil || port == "" || g.isBlockedHost(host) || g.isProtectedHost(host, port, g.protectedListeners()) {
		return true
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	if _, err := netip.ParseAddr(host); err == nil {
		_, err = g.resolve(context.Background(), host, port, u.Scheme == "http")
		return err != nil
	}
	return false
}

func (g *guardedClient) validateURL(ctx context.Context, raw string) error {
	if raw == "" || !safeText(raw, 4096) || strings.Contains(raw, "#") {
		return errUnsafeEndpoint
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Opaque != "" || u.Fragment != "" ||
		(u.Scheme != "https" && (u.Scheme != "http" || !g.allowPrivate)) ||
		strings.Contains(u.Hostname(), "%") {
		return errUnsafeEndpoint
	}
	_, err = g.resolve(ctx, u.Hostname(), endpointPort(u), u.Scheme == "http")
	return err
}

func (g *guardedClient) resolve(ctx context.Context, host, port string, requirePrivate bool) ([]netip.Addr, error) {
	host, err := canonicalHost(host)
	port = canonicalPort(port)
	if err != nil || port == "" {
		return nil, errUnsafeEndpoint
	}
	listeners := g.protectedListeners()
	if g.isBlockedHost(host) || g.isProtectedHost(host, port, listeners) {
		return nil, errUnsafeEndpoint
	}
	var ips []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		ips = []netip.Addr{ip}
	} else {
		lookupCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		ips, err = g.lookup(lookupCtx, host)
		cancel()
		if err != nil || len(ips) == 0 {
			return nil, g.endpointUnavailable()
		}
		if len(ips) > 64 {
			return nil, errUnsafeEndpoint
		}
	}
	listenerPort := slices.ContainsFunc(listeners, func(endpoint protectedEndpoint) bool { return endpoint.port == port })
	var locals map[netip.Addr]bool
	switch {
	case listenerPort && g.approval:
		// User-selected gateways must not reach a newly assigned Hub address.
		interfaces, err := net.InterfaceAddrs()
		if err != nil {
			return nil, errUnsafeEndpoint
		}
		locals = interfaceAddresses(interfaces)
	case listenerPort || g.publicMetadata:
		locals = g.locals()
	}
	resolved := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		ip = ip.Unmap()
		private := egress.PrivateIP(ip)
		if egress.BlockedIP(ip) || (!isPublicIP(ip) && (!g.allowPrivate || !private)) || (requirePrivate && !private) {
			return nil, errUnsafeEndpoint
		}
		if g.publicMetadata && (locals[ip] || inPrefixes(ip, metadataSpecialUsePrefixes)) {
			return nil, errUnsafeEndpoint
		}
		if listenerPort && (ip.IsLoopback() || locals[ip]) {
			return nil, errUnsafeEndpoint
		}
		resolved = append(resolved, ip)
	}
	return resolved, nil
}

var (
	nonPublicPrefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("224.0.0.0/4"), netip.MustParsePrefix("240.0.0.0/4"),
		netip.MustParsePrefix("::/128"), netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10"),
		netip.MustParsePrefix("ff00::/8"), netip.MustParsePrefix("2001:db8::/32"),
		netip.MustParsePrefix("2001::/32"), netip.MustParsePrefix("2002::/16"),
		netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("64:ff9b:1::/48"),
	}
	// Additional IANA special-purpose ranges excluded for public metadata fetches.
	metadataSpecialUsePrefixes = []netip.Prefix{
		netip.MustParsePrefix("192.31.196.0/24"), netip.MustParsePrefix("192.52.193.0/24"),
		netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("192.175.48.0/24"),
		netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2620:4f:8000::/48"),
		netip.MustParsePrefix("3fff::/20"),
	}
	globalIPv6 = netip.MustParsePrefix("2000::/3")
)

func inPrefixes(ip netip.Addr, prefixes []netip.Prefix) bool {
	return slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return p.Contains(ip) })
}

func isPublicIP(ip netip.Addr) bool {
	return ip.IsGlobalUnicast() && (!ip.Is6() || globalIPv6.Contains(ip)) && !inPrefixes(ip, nonPublicPrefixes)
}

type interfaceAddressCache struct {
	mu      sync.RWMutex
	addrs   map[netip.Addr]bool
	expires time.Time
}

var cachedInterfaceAddresses interfaceAddressCache

func localAddresses() map[netip.Addr]bool {
	return cachedInterfaceAddresses.snapshot(time.Now(), net.InterfaceAddrs)
}

// snapshot publishes a read-only map and replaces it when the cache expires.
func (c *interfaceAddressCache) snapshot(now time.Time, read func() ([]net.Addr, error)) map[netip.Addr]bool {
	c.mu.RLock()
	addrs, expires := c.addrs, c.expires
	c.mu.RUnlock()
	if now.Before(expires) {
		return addrs
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if now.Before(c.expires) {
		return c.addrs
	}
	interfaces, err := read()
	if err != nil {
		return c.addrs
	}
	c.addrs, c.expires = interfaceAddresses(interfaces), now.Add(localAddressTTL)
	return c.addrs
}

func interfaceAddresses(interfaces []net.Addr) map[netip.Addr]bool {
	addrs := make(map[netip.Addr]bool, len(interfaces))
	for _, addr := range interfaces {
		prefix, err := netip.ParsePrefix(addr.String())
		if err == nil {
			addrs[prefix.Addr().Unmap().WithZone("")] = true
		}
	}
	return addrs
}

func (g *guardedClient) dialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, errUnsafeEndpoint
	}
	// Scheme-specific checks happen in RoundTrip. The address is resolved again
	// here and the verified IP itself, never the original name, is dialled.
	options, _ := ctx.Value(guardedDialContextKey{}).(guardedDialOptions)
	deadline := time.Now().Add(providerTimeout)
	if !options.deadline.IsZero() && options.deadline.Before(deadline) {
		deadline = options.deadline
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	deadline, _ = ctx.Deadline()
	ips, err := g.resolve(ctx, host, port, options.requirePrivate)
	if err != nil {
		return nil, err
	}
	for _, ip := range alternateDialAddresses(ips) {
		remaining := time.Until(deadline)
		if remaining <= 0 || ctx.Err() != nil {
			break
		}
		attemptCtx, cancel := context.WithTimeout(ctx, min(3*time.Second, remaining/2))
		conn, err := g.dial(attemptCtx, network, net.JoinHostPort(ip.String(), port))
		cancel()
		if err == nil {
			return conn, nil
		}
	}
	return nil, g.endpointUnavailable()
}

func alternateDialAddresses(ips []netip.Addr) []netip.Addr {
	// Keep the resolver's preference for the first address family.
	var primary, secondary []netip.Addr
	seen := make(map[netip.Addr]bool, len(ips))
	for _, ip := range ips {
		if seen[ip] {
			continue
		}
		seen[ip] = true
		if ip.Is4() == ips[0].Is4() {
			primary = append(primary, ip)
		} else {
			secondary = append(secondary, ip)
		}
	}
	attempts := min(maxDialAddresses, len(seen))
	ordered := make([]netip.Addr, 0, attempts)
	for len(ordered) < attempts {
		if len(primary) != 0 {
			ordered = append(ordered, primary[0])
			primary = primary[1:]
		}
		primary, secondary = secondary, primary
	}
	return ordered
}

type guardedDialContextKey struct{}

type guardedDialOptions struct {
	requirePrivate bool
	deadline       time.Time
}

func (g *guardedClient) RoundTrip(req *http.Request) (*http.Response, error) {
	g.mu.RLock()
	base := g.transport
	g.mu.RUnlock()
	if req == nil || req.URL == nil {
		return nil, errUnsafeEndpoint
	}
	if err := g.validateURL(req.Context(), req.URL.String()); err != nil {
		return nil, err
	}
	// http.Transport retains context values when detaching the dial from the
	// request context. Carry the request deadline as well as the scheme policy.
	deadline, _ := req.Context().Deadline()
	ctx := context.WithValue(req.Context(), guardedDialContextKey{}, guardedDialOptions{
		requirePrivate: req.URL.Scheme == "http",
		deadline:       deadline,
	})
	response, err := base.RoundTrip(req.Clone(ctx))
	if err != nil {
		if IsUnsafeEndpoint(err) {
			return nil, errUnsafeEndpoint
		}
		if g.approval {
			_, cert := errors.AsType[*tls.CertificateVerificationError](err)
			_, record := errors.AsType[tls.RecordHeaderError](err)
			_, alert := errors.AsType[tls.AlertError](err)
			if cert || record || alert {
				return nil, egress.ErrTLS
			}
		}
		return nil, g.endpointUnavailable()
	}
	defer response.Body.Close()
	maxResponse := maxProviderResponse
	if g.publicMetadata {
		maxResponse = maxMetadataResponse
	}
	if response.ContentLength > int64(maxResponse) {
		return nil, errUnsafeEndpoint
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, int64(maxResponse)+1))
	if err != nil {
		return nil, g.endpointUnavailable()
	}
	if len(body) > maxResponse {
		return nil, errUnsafeEndpoint
	}
	response.Body = io.NopCloser(bytes.NewReader(body))
	return response, nil
}
