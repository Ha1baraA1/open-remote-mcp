package agentrelease

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var (
	ErrReleaseUnpublished      = errors.New("agent release is missing from the index")
	ErrManifestMismatch        = errors.New("release manifest does not match the index")
	ErrReleaseSelectionChanged = errors.New("the reviewed release changed")
)

const (
	// DefaultSourceURL is the official public HTTPS release catalog used when
	// HubConfig.AgentReleaseBaseURL is omitted. Pass "none" to disable Agent
	// release discovery and Console installer downloads explicitly.
	DefaultSourceURL     = "https://ha1baraa1.github.io/open-remote-mcp/releases"
	DisabledSourceURL    = "none"
	maxReleaseURLBytes   = 2048
)

func parseURL(raw string) (*url.URL, error) {
	badURL := errors.New("agent release URL must be canonical HTTPS without credentials, query, or fragment")
	if len(raw) > maxReleaseURLBytes || !utf8.ValidString(raw) || strings.ContainsFunc(raw, func(r rune) bool {
		return r == '#' || r == '\\' || unicode.IsSpace(r) || unicode.IsControl(r)
	}) {
		return nil, badURL
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.Opaque != "" || u.ForceQuery || u.RawQuery != "" || u.RawPath != "" ||
		(u.Path != "" && path.Clean(u.Path) != u.Path) ||
		strings.ContainsFunc(u.Path, func(r rune) bool {
			return r == '%' || r == '\\' || unicode.IsSpace(r) || unicode.IsControl(r)
		}) {
		return nil, badURL
	}

	host, port := strings.ToLower(u.Hostname()), u.Port()
	bracketed := strings.HasPrefix(u.Host, "[")
	if bracketed {
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			return nil, badURL
		}
		host = addr.String()
	} else if strings.ContainsAny(host, ":%[]") {
		return nil, badURL
	}
	if port != "" {
		p, err := strconv.ParseUint(port, 10, 16)
		if err != nil || p == 0 {
			return nil, badURL
		}
		port = strconv.FormatUint(p, 10)
		if p == 443 {
			port = ""
		}
	} else if strings.HasSuffix(u.Host, ":") {
		return nil, badURL
	}
	switch {
	case port != "":
		u.Host = net.JoinHostPort(host, port)
	case bracketed:
		u.Host = "[" + host + "]"
	default:
		u.Host = host
	}
	return u, nil
}

func parseBaseURL(raw string) (*url.URL, error) {
	// Trimming one slash from a doubled root would leave a second, noncanonical identity.
	if strings.HasSuffix(raw, "//") {
		return nil, errors.New("agent release source has a redundant trailing slash")
	}
	return parseURL(strings.TrimSuffix(raw, "/"))
}

// ResolveSourceURL normalizes an optional Hub release source setting.
// An empty string selects DefaultSourceURL; DisabledSourceURL ("none") returns "".
func ResolveSourceURL(raw string) string {
	switch raw {
	case "":
		return DefaultSourceURL
	case DisabledSourceURL:
		return ""
	default:
		return raw
	}
}

// ValidateSourceURL accepts a canonical HTTPS source, an empty default source,
// or DisabledSourceURL ("none").
func ValidateSourceURL(raw string) error {
	resolved := ResolveSourceURL(raw)
	if resolved == "" {
		return nil
	}
	_, err := parseBaseURL(resolved)
	return err
}

// AllowedOrigins is the Agent's optional set of allowed HTTPS download origins.
// Its zero value allows any valid HTTPS release URL.
type AllowedOrigins struct {
	hosts map[string]struct{}
}

func ParseAllowedOrigins(raw []string) (AllowedOrigins, error) {
	if len(raw) == 0 {
		return AllowedOrigins{}, nil
	}
	origins := AllowedOrigins{hosts: make(map[string]struct{}, len(raw))}
	for i, value := range raw {
		u, err := parseURL(value)
		if err != nil || (u.Path != "" && u.Path != "/") {
			return AllowedOrigins{}, fmt.Errorf("invalid agent release HTTPS origin at index %d", i)
		}
		origins.hosts[u.Host] = struct{}{}
	}
	return origins, nil
}

func (o AllowedOrigins) AllowsURL(raw string) bool {
	u, err := parseURL(raw)
	if err != nil {
		return false
	}
	_, allowed := o.hosts[u.Host]
	return len(o.hosts) == 0 || allowed
}

type SourceOptions struct {
	ExpectedTunnelProto int
	Verifier            *Verifier
	Transport           http.RoundTripper
}

type Source struct {
	base          *url.URL
	client        *http.Client
	cache         *indexCache
	expectedProto int
	verifier      *Verifier
}

// NewSource returns a nil source when the release base URL is empty.
func NewSource(baseURL string, opts SourceOptions) (*Source, error) {
	if baseURL == "" {
		return nil, nil
	}
	base, err := parseBaseURL(baseURL)
	if err != nil {
		return nil, err
	}
	if opts.ExpectedTunnelProto < 1 {
		return nil, errors.New("agent release requires a positive tunnel protocol")
	}
	transport := opts.Transport
	if transport == nil {
		transport = &http.Transport{
			Proxy:                  http.ProxyFromEnvironment,
			DialContext:            (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			ForceAttemptHTTP2:      true,
			MaxIdleConns:           16,
			IdleConnTimeout:        90 * time.Second,
			TLSHandshakeTimeout:    10 * time.Second,
			MaxResponseHeaderBytes: 64 << 10,
		}
	}
	return &Source{
		base:          base,
		cache:         &indexCache{limit: maxCachedIndexes},
		expectedProto: opts.ExpectedTunnelProto,
		verifier:      opts.Verifier,
		client: &http.Client{
			Timeout:   12 * time.Second,
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (s *Source) URL() string {
	if s == nil {
		return ""
	}
	return s.base.String()
}

// WithURL selects an alternative canonical HTTPS release source while
// preserving the Hub's transport and signature verifier.
func (s *Source) WithURL(raw string) (*Source, error) {
	if raw == "" {
		return s, nil
	}
	if s == nil {
		return nil, errors.New("agent release source is disabled")
	}
	u, err := parseBaseURL(raw)
	if err != nil {
		return nil, err
	}
	out := *s
	out.base = u
	return &out, nil
}

func updateTargets(agents []Agent) (map[string]struct{}, error) {
	if len(agents) == 0 {
		return nil, errors.New("at least one Agent update target is required")
	}
	targets := make(map[string]struct{}, len(agents))
	for _, agent := range agents {
		if !agent.Valid() || !agent.CanUpdate {
			return nil, errors.New("Agent update capability is unavailable")
		}
		targets[agent.TargetKey()] = struct{}{}
	}
	return targets, nil
}

// ListVersions filters one cached index for versions compatible with all targets.
func (s *Source) ListVersions(ctx context.Context, agents []Agent) ([]VersionSummary, error) {
	if s == nil {
		return nil, errors.New("agent release source is disabled")
	}
	targets, err := updateTargets(agents)
	if err != nil {
		return nil, err
	}
	idx, err := s.index(ctx, false)
	if err != nil {
		return nil, err
	}
	versions := make([]VersionSummary, 0, len(idx.Releases))
	for _, entry := range idx.Releases {
		if entry.TunnelProto != s.expectedProto || !coversTargets(entry.Targets, targets) {
			continue
		}
		versions = append(versions, VersionSummary{
			Version: entry.Version, PublishedAt: entry.PublishedAt,
			Prerelease:  entry.Prerelease || IsPrerelease(entry.Version),
			SelectionID: s.selectionID(entry),
		})
	}
	return versions, nil
}

func (s *Source) selectionID(entry IndexEntry) SelectionID {
	digest := sha256.Sum256([]byte("agent-release-selection-v1\x00" + s.URL() + "\x00" + entry.Version + "\x00" + entry.ManifestSHA256))
	return SelectionID(hex.EncodeToString(digest[:]))
}

func coversTargets(available []string, requested map[string]struct{}) bool {
	count := 0
	for _, target := range available {
		if _, found := requested[target]; found {
			count++
		}
	}
	return count == len(requested)
}

// OffersForSelection verifies the selected source and manifest against a fresh
// index. Results follow the input order with independent signature slices.
func (s *Source) OffersForSelection(ctx context.Context, version string, selected SelectionID, agents []Agent) ([]Offer, error) {
	if !selected.Valid() {
		return nil, ErrReleaseSelectionChanged
	}
	if s == nil || !ValidVersion(version) {
		return nil, errors.New("invalid agent release source or version")
	}
	targets, err := updateTargets(agents)
	if err != nil {
		return nil, err
	}
	entry, err := s.releaseIndexEntry(ctx, version)
	if err != nil {
		return nil, err
	}
	if selected != s.selectionID(entry) {
		return nil, ErrReleaseSelectionChanged
	}
	m, err := s.fetchManifest(ctx, entry)
	if err != nil {
		return nil, err
	}
	byTarget := make(map[string]Offer, len(targets))
	for _, asset := range m.Assets {
		target := asset.TargetKey()
		if _, wanted := targets[target]; !wanted {
			continue
		}
		if s.verifier != nil {
			if err := s.verifier.VerifyAsset(m.Version, m.TunnelProto, asset); err != nil {
				return nil, err
			}
		}
		assetURL := s.base.JoinPath(m.Version, asset.Path).String()
		if len(assetURL) > maxReleaseURLBytes {
			return nil, errors.New("agent release asset URL is too long")
		}
		byTarget[target] = Offer{
			Version: m.Version, TunnelProto: m.TunnelProto, OS: asset.OS, Arch: asset.Arch, Variant: asset.Variant,
			URL: assetURL, SHA256: asset.SHA256, Size: asset.Size,
			Signatures: asset.Signatures, ManifestSHA256: entry.ManifestSHA256,
		}
	}
	if len(byTarget) != len(targets) {
		return nil, errors.New("release has no valid asset for this Agent target")
	}
	out := make([]Offer, len(agents))
	for i, agent := range agents {
		offer := byTarget[agent.TargetKey()]
		offer.Signatures = slices.Clone(offer.Signatures)
		out[i] = offer
	}
	return out, nil
}

func (s *Source) releaseIndexEntry(ctx context.Context, version string) (IndexEntry, error) {
	idx, err := s.index(ctx, true)
	if err != nil {
		return IndexEntry{}, err
	}
	entry := idx.Entry(version)
	if entry == nil {
		return IndexEntry{}, ErrReleaseUnpublished
	}
	if entry.TunnelProto != s.expectedProto {
		return IndexEntry{}, errors.New("agent release index uses a different tunnel protocol")
	}
	return *entry, nil
}

func (s *Source) fetchManifest(ctx context.Context, entry IndexEntry) (Manifest, error) {
	url := s.base.JoinPath(entry.ManifestPath).String()
	res, err := s.request(ctx, url, "")
	if err != nil {
		return Manifest{}, fmt.Errorf("read release manifest: %w", err)
	}
	defer res.Body.Close()
	raw, err := readMetadata(res, MaxManifestBytes)
	if err != nil {
		return Manifest{}, fmt.Errorf("read release manifest: %w", err)
	}
	digest := sha256.Sum256(raw)
	if int64(len(raw)) != entry.ManifestSize || hex.EncodeToString(digest[:]) != entry.ManifestSHA256 {
		return Manifest{}, ErrManifestMismatch
	}
	m, err := ParseManifest(raw, entry.Version)
	if err == nil && m.TunnelProto != s.expectedProto {
		err = errors.New("agent release manifest uses a different tunnel protocol")
	}
	return m, err
}

func (s *Source) index(ctx context.Context, refresh bool) (Index, error) {
	url := s.base.JoinPath("index.json").String()
	return s.cache.get(ctx, url, refresh, func(ctx context.Context, prior cachedIndex) (cachedIndex, error) {
		res, err := s.request(ctx, url, prior.etag)
		if err != nil {
			return cachedIndex{}, fmt.Errorf("read release index: %w", err)
		}
		defer res.Body.Close()
		if res.StatusCode == http.StatusNotModified {
			if prior.etag == "" {
				return cachedIndex{}, errors.New("agent release index returned 304 without a cached ETag")
			}
			return prior, nil
		}
		raw, err := readMetadata(res, MaxIndexBytes)
		if err != nil {
			return cachedIndex{}, fmt.Errorf("read release index: %w", err)
		}
		idx, err := ParseIndex(raw)
		return cachedIndex{index: idx, etag: res.Header.Get("ETag")}, err
	})
}

func (s *Source) request(ctx context.Context, rawURL, etag string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Cache-Control", "no-cache")
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	res, err := s.client.Do(req)
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return nil, urlErr.Err
	}
	return res, err
}

func readMetadata(res *http.Response, maxBytes int64) ([]byte, error) {
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected HTTP status %d", res.StatusCode)
	}
	if res.ContentLength > maxBytes {
		return nil, errors.New("agent release metadata response is too large")
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, errors.New("agent release metadata response is too large")
	}
	return raw, nil
}
