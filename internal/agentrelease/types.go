// Package agentrelease validates Agent release metadata and signs update claims.
package agentrelease

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
)

const (
	WindowsAgentExecutable    = "ha1bara-remote-mcp-agent.exe"
	WindowsRecoveryExecutable = "ha1bara-remote-mcp-agent-recovery.exe"

	SchemaVersion        = 1
	DefaultVariant       = "standard"
	MaxAssetSize         = 128 << 20
	MaxIndexBytes        = 1 << 20
	MaxManifestBytes     = 64 << 10
	maxSignaturesPerItem = 4
)

var (
	versionLabel   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._+-]{0,63}$`)
	variantPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
)

// Agent describes a reported build identity and its update capability.
type Agent struct {
	Version   string `json:"version"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
	Variant   string `json:"variant"`
	CanUpdate bool   `json:"can_update"`
}

func (a Agent) Valid() bool {
	return versionLabel.MatchString(a.Version) && validTarget(a.OS, a.Arch, a.Variant) &&
		(!a.CanUpdate || ValidVersion(a.Version))
}

func (a Agent) TargetKey() string { return targetKey(a.OS, a.Arch, a.Variant) }

type Signature struct {
	KeyID string `json:"kid"`
	Sig   string `json:"sig"`
}

// Offer pins the release, platform and exact asset bytes for an update.
type Offer struct {
	Version        string      `json:"version"`
	TunnelProto    int         `json:"tunnel_proto"`
	OS             string      `json:"os"`
	Arch           string      `json:"arch"`
	Variant        string      `json:"variant"`
	URL            string      `json:"url"`
	SHA256         string      `json:"sha256"`
	Size           int64       `json:"size"`
	Signatures     []Signature `json:"signatures,omitempty"`
	ManifestSHA256 string      `json:"manifest_sha256,omitempty"`
}

func (o Offer) Matches(a Agent) bool {
	return o.OS == a.OS && o.Arch == a.Arch && o.Variant == a.Variant
}

// Valid checks the offer's structure. Use Verifier.VerifyOffer to authenticate it.
func (o Offer) Valid() bool {
	rel := AssetRelPath(o.OS, o.Arch, o.Variant)
	if rel == "" || !ValidVersion(o.Version) || o.TunnelProto < 1 ||
		!validFile(o.SHA256, o.Size) || !validSignatures(o.Signatures) ||
		o.ManifestSHA256 != "" && !lowerHex(o.ManifestSHA256, 64) {
		return false
	}
	u, err := parseURL(o.URL)
	return err == nil && strings.HasSuffix(u.Path, "/"+o.Version+"/"+rel)
}

// SelectionID identifies the source and exact manifest behind a catalog row.
type SelectionID string

func (id SelectionID) Valid() bool { return lowerHex(string(id), 64) }

type VersionSummary struct {
	Version     string      `json:"version"`
	PublishedAt time.Time   `json:"published_at"`
	Prerelease  bool        `json:"prerelease"`
	SelectionID SelectionID `json:"selection_id"`
}

type Index struct {
	Schema      int          `json:"schema"`
	GeneratedAt time.Time    `json:"generated_at"`
	Releases    []IndexEntry `json:"releases"`
}

// Entry returns the indexed release for an exact tag.
func (idx *Index) Entry(version string) *IndexEntry {
	for i := range idx.Releases {
		if idx.Releases[i].Version == version {
			return &idx.Releases[i]
		}
	}
	return nil
}

type IndexEntry struct {
	Version        string    `json:"version"`
	PublishedAt    time.Time `json:"published_at"`
	Prerelease     bool      `json:"prerelease"`
	TunnelProto    int       `json:"tunnel_proto"`
	ManifestPath   string    `json:"manifest_path"`
	ManifestSHA256 string    `json:"manifest_sha256"`
	ManifestSize   int64     `json:"manifest_size"`
	Targets        []string  `json:"targets"`
}

type Manifest struct {
	Schema      int              `json:"schema"`
	Version     string           `json:"version"`
	Commit      string           `json:"commit"`
	PublishedAt time.Time        `json:"published_at"`
	TunnelProto int              `json:"tunnel_proto"`
	Assets      []Asset          `json:"assets"`
	Installers  []InstallerAsset `json:"installers,omitempty"`
}

type Asset struct {
	OS         string      `json:"os"`
	Arch       string      `json:"arch"`
	Variant    string      `json:"variant"`
	Path       string      `json:"path"`
	SHA256     string      `json:"sha256"`
	Size       int64       `json:"size"`
	Signatures []Signature `json:"signatures,omitempty"`
}

func (a Asset) TargetKey() string { return targetKey(a.OS, a.Arch, a.Variant) }

type InstallerAsset struct {
	OS         string      `json:"os"`
	Arch       string      `json:"arch"`
	Variant    string      `json:"variant"`
	Format     string      `json:"format"`
	Path       string      `json:"path"`
	SHA256     string      `json:"sha256"`
	Size       int64       `json:"size"`
	Signatures []Signature `json:"signatures,omitempty"`
}

func validTarget(os, arch, variant string) bool {
	return (os == "linux" || os == "android" || os == "windows" || os == "darwin") &&
		(arch == "amd64" || arch == "arm64") && variantPattern.MatchString(variant)
}

func targetKey(os, arch, variant string) string { return os + "/" + arch + "/" + variant }

func assetName(variant string) string {
	if variant == DefaultVariant {
		return "agent"
	}
	return "agent-" + variant
}

// AssetRelPath returns the canonical relative path for a valid build target.
func AssetRelPath(os, arch, variant string) string {
	if !validTarget(os, arch, variant) {
		return ""
	}
	name := assetName(variant)
	if os == "windows" {
		name += ".exe"
	}
	return os + "/" + arch + "/" + name
}

// InstallerRelPath returns the canonical path for a Windows installer archive.
func InstallerRelPath(os, arch, variant, format string) string {
	if os != "windows" || format != "zip" || !validTarget(os, arch, variant) {
		return ""
	}
	return os + "/" + arch + "/" + assetName(variant) + ".zip"
}

func lowerHex(s string, length int) bool {
	return len(s) == length && strings.TrimLeft(s, "0123456789abcdef") == ""
}

func validFile(sha string, size int64) bool {
	return size > 0 && size <= MaxAssetSize && lowerHex(sha, 64)
}

// ParseIndex validates the release index and orders entries by descending CompareVersion precedence.
func ParseIndex(raw []byte) (Index, error) {
	var idx Index
	if len(raw) > MaxIndexBytes {
		return Index{}, errors.New("agent release index exceeds 1 MiB")
	}
	if err := strictjson.DecodeBytes(raw, &idx, strictjson.Options{}); err != nil {
		return Index{}, fmt.Errorf("invalid agent release index: %w", err)
	}
	if idx.Schema != SchemaVersion || idx.GeneratedAt.IsZero() || idx.Releases == nil {
		return Index{}, errors.New("invalid agent release index header")
	}
	versions := make(map[string]semVersion, len(idx.Releases))
	for i, e := range idx.Releases {
		parsed, ok := parseVersion(e.Version)
		if !ok || e.PublishedAt.IsZero() || e.TunnelProto < 1 ||
			e.ManifestPath != e.Version+"/release.json" || !lowerHex(e.ManifestSHA256, 64) ||
			e.ManifestSize < 1 || e.ManifestSize > MaxManifestBytes || len(e.Targets) == 0 {
			return Index{}, fmt.Errorf("invalid agent release index entry %d", i)
		}
		if _, exists := versions[e.Version]; exists {
			return Index{}, fmt.Errorf("duplicate version in agent release index entry %d", i)
		}
		versions[e.Version] = parsed
		targets := make(map[string]struct{}, len(e.Targets))
		for _, target := range e.Targets {
			os, rest, osOK := strings.Cut(target, "/")
			arch, variant, archOK := strings.Cut(rest, "/")
			if !osOK || !archOK || !validTarget(os, arch, variant) {
				return Index{}, fmt.Errorf("invalid target in agent release index entry %d", i)
			}
			if _, exists := targets[target]; exists {
				return Index{}, fmt.Errorf("duplicate target in agent release index entry %d", i)
			}
			targets[target] = struct{}{}
		}
	}
	slices.SortFunc(idx.Releases, func(a, b IndexEntry) int {
		if order := versions[b.Version].compare(versions[a.Version]); order != 0 {
			return order
		}
		return strings.Compare(a.Version, b.Version)
	})
	return idx, nil
}

// ParseManifest validates metadata for the expected release tag.
func ParseManifest(raw []byte, expectedVersion string) (Manifest, error) {
	var m Manifest
	if len(raw) > MaxManifestBytes {
		return Manifest{}, errors.New("agent release manifest exceeds 64 KiB")
	}
	if err := strictjson.DecodeBytes(raw, &m, strictjson.Options{}); err != nil {
		return Manifest{}, fmt.Errorf("invalid agent release manifest: %w", err)
	}
	if m.Schema != SchemaVersion || m.Version != expectedVersion || !ValidVersion(m.Version) ||
		!lowerHex(m.Commit, 40) || m.PublishedAt.IsZero() || m.TunnelProto < 1 || len(m.Assets) == 0 {
		return Manifest{}, errors.New("invalid agent release manifest header")
	}
	assets := make(map[string]struct{}, len(m.Assets))
	for i, a := range m.Assets {
		rel := AssetRelPath(a.OS, a.Arch, a.Variant)
		if rel == "" || a.Path != rel || !validFile(a.SHA256, a.Size) || !validSignatures(a.Signatures) {
			return Manifest{}, fmt.Errorf("invalid agent release asset %d", i)
		}
		key := a.TargetKey()
		if _, exists := assets[key]; exists {
			return Manifest{}, fmt.Errorf("duplicate target in agent release asset %d", i)
		}
		assets[key] = struct{}{}
	}
	installers := make(map[string]struct{}, len(m.Installers))
	for i, a := range m.Installers {
		rel := InstallerRelPath(a.OS, a.Arch, a.Variant, a.Format)
		if rel == "" || a.Path != rel || !validFile(a.SHA256, a.Size) || !validSignatures(a.Signatures) {
			return Manifest{}, fmt.Errorf("invalid agent release installer %d", i)
		}
		if _, exists := installers[rel]; exists {
			return Manifest{}, fmt.Errorf("duplicate target in agent release installer %d", i)
		}
		installers[rel] = struct{}{}
	}
	return m, nil
}
