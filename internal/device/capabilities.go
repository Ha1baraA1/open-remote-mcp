package device

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
)

// Capability contract quotas shared between Agent, tunnel, Store, and Hub.
const (
	MaxCapabilitiesPerDevice           = 32
	MaxDeviceCapabilitiesManifestBytes = 64 << 10
	MaxCapabilityNameBytes             = 48
	MaxCapabilitySummaryBytes          = 120
	MaxCapabilityDescriptionBytes      = 500
	MaxCapabilityParams                = 16
	MaxCapabilityStringBytes           = 4096
	MaxCapabilityEnumItems             = 32
	MaxCapabilityEnumItemBytes         = 256
	MaxCapabilityPatternBytes          = 256
	MaxCapabilityTimeoutSeconds        = 7200
)

// CapabilityManifest is the host-pinned capability contract reported by an Agent
// over the tunnel and cached in Hub storage for offline discovery and policy checks.
type CapabilityManifest struct {
	Name              string          `json:"name"`
	Summary           string          `json:"summary"`
	Description       string          `json:"description,omitempty"`
	ParamsSummary     []string        `json:"params,omitempty"`
	InputSchema       json.RawMessage `json:"input_schema"`
	MaxTimeoutSeconds int             `json:"max_timeout_seconds"`
	RequireApproval   bool            `json:"require_approval,omitempty"`
	ContractHash      string          `json:"contract_hash"`
}

func (m CapabilityManifest) Clone() CapabilityManifest {
	out := m
	out.ParamsSummary = slices.Clone(m.ParamsSummary)
	out.InputSchema = bytes.Clone(m.InputSchema)
	return out
}

func CloneCapabilityManifests(list []CapabilityManifest) []CapabilityManifest {
	if len(list) == 0 {
		return nil
	}
	out := make([]CapabilityManifest, len(list))
	for i, m := range list {
		out[i] = m.Clone()
	}
	return out
}

func FindCapability(list []CapabilityManifest, name string) (CapabilityManifest, bool) {
	for _, m := range list {
		if m.Name == name {
			return m, true
		}
	}
	return CapabilityManifest{}, false
}

func validLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// Valid validates one CapabilityManifest reported across the tunnel or stored in DB.
func (m CapabilityManifest) Valid() bool {
	if !ValidCapabilityName(m.Name) {
		return false
	}
	if m.Summary == "" || len(m.Summary) > MaxCapabilitySummaryBytes || !utf8.ValidString(m.Summary) ||
		strings.TrimSpace(m.Summary) != m.Summary || strings.IndexFunc(m.Summary, unicode.IsControl) >= 0 {
		return false
	}
	if len(m.Description) > MaxCapabilityDescriptionBytes || !utf8.ValidString(m.Description) ||
		strings.IndexFunc(m.Description, func(r rune) bool { return unicode.IsControl(r) && r != '\n' && r != '\t' }) >= 0 {
		return false
	}
	if len(m.ParamsSummary) > MaxCapabilityParams {
		return false
	}
	if m.MaxTimeoutSeconds < 1 || m.MaxTimeoutSeconds > MaxCapabilityTimeoutSeconds {
		return false
	}
	if !validLowerHex64(m.ContractHash) {
		return false
	}
	if !validCapabilityInputSchema(m.InputSchema, m.ParamsSummary) {
		return false
	}
	return true
}

// CapabilityInputSchema is the closed schema shared by manifest validation and projection.
type CapabilityInputSchema struct {
	Type                 string                               `json:"type"`
	Properties           map[string]*CapabilityPropertySchema `json:"properties"`
	Required             []string                             `json:"required,omitempty"`
	AdditionalProperties bool                                 `json:"additionalProperties"`
}

// CapabilityPropertySchema retains exact integer bounds and scalar default values.
type CapabilityPropertySchema struct {
	Type        string          `json:"type"`
	Description string          `json:"description,omitempty"`
	Default     json.RawMessage `json:"default,omitempty"`
	Enum        []string        `json:"enum,omitempty"`
	Pattern     *string         `json:"pattern,omitempty"`
	MinLength   json.RawMessage `json:"minLength,omitempty"`
	MaxLength   json.RawMessage `json:"maxLength,omitempty"`
	Minimum     json.RawMessage `json:"minimum,omitempty"`
	Maximum     json.RawMessage `json:"maximum,omitempty"`
}

var capabilitySchemaFieldRules = strictjson.FieldRules{
	reflect.TypeFor[CapabilityInputSchema](): {
		"type":                 strictjson.Required,
		"properties":           strictjson.Required,
		"additionalProperties": strictjson.Required,
	},
	reflect.TypeFor[CapabilityPropertySchema](): {
		"type": strictjson.Required,
	},
}

func validCapabilityInputSchema(raw json.RawMessage, paramsSummary []string) bool {
	if len(raw) == 0 || len(raw) > MaxDeviceCapabilitiesManifestBytes {
		return false
	}
	var schema CapabilityInputSchema
	if strictjson.DecodeBytes(raw, &schema, strictjson.Options{
		MaxDepth:               4,
		RequireExactFieldNames: true,
		RejectNullValues:       true,
		FieldRules:             capabilitySchemaFieldRules,
	}) != nil {
		return false
	}
	if schema.Type != "object" || schema.AdditionalProperties {
		return false
	}
	if len(schema.Properties) > MaxCapabilityParams {
		return false
	}
	for name, prop := range schema.Properties {
		if !ValidCapabilityParamName(name) || !validCapabilityProperty(prop) {
			return false
		}
	}
	seenReq := make(map[string]struct{}, len(schema.Required))
	for _, req := range schema.Required {
		if _, ok := schema.Properties[req]; !ok {
			return false
		}
		if _, dup := seenReq[req]; dup {
			return false
		}
		seenReq[req] = struct{}{}
	}
	if len(paramsSummary) != len(schema.Properties) {
		return false
	}
	seenSummary := make(map[string]struct{}, len(paramsSummary))
	for _, item := range paramsSummary {
		optional := strings.HasSuffix(item, "?")
		name := strings.TrimSuffix(item, "?")
		if !ValidCapabilityParamName(name) {
			return false
		}
		if _, ok := schema.Properties[name]; !ok {
			return false
		}
		if _, dup := seenSummary[name]; dup {
			return false
		}
		seenSummary[name] = struct{}{}
		_, isReq := seenReq[name]
		if optional == isReq {
			return false
		}
	}
	return true
}

func validCapabilityProperty(prop *CapabilityPropertySchema) bool {
	if len(prop.Description) > MaxCapabilityDescriptionBytes || !utf8.ValidString(prop.Description) ||
		strings.IndexFunc(prop.Description, func(r rune) bool { return unicode.IsControl(r) && r != '\n' && r != '\t' }) >= 0 {
		return false
	}
	switch prop.Type {
	case "string":
		if len(prop.Minimum) > 0 || len(prop.Maximum) > 0 || len(prop.MinLength) == 0 || len(prop.MaxLength) == 0 {
			return false
		}
		minLen, okMin := parseStrictJSONInt64(prop.MinLength)
		maxLen, okMax := parseStrictJSONInt64(prop.MaxLength)
		if !okMin || !okMax || minLen < 0 || maxLen < 1 || minLen > maxLen || maxLen > MaxCapabilityStringBytes {
			return false
		}
		var compiledPattern *regexp.Regexp
		if prop.Pattern != nil {
			if len(*prop.Pattern) > MaxCapabilityPatternBytes || !utf8.ValidString(*prop.Pattern) {
				return false
			}
			var err error
			compiledPattern, err = regexp.Compile(*prop.Pattern)
			if err != nil {
				return false
			}
		}
		matches := func(value string) bool {
			runes := int64(utf8.RuneCountInString(value))
			return runes >= minLen && runes <= maxLen && strings.IndexFunc(value, unicode.IsControl) < 0 &&
				(compiledPattern == nil || compiledPattern.MatchString(value))
		}
		var seenEnum map[string]struct{}
		if prop.Enum != nil {
			if len(prop.Enum) == 0 || len(prop.Enum) > MaxCapabilityEnumItems {
				return false
			}
			seenEnum = make(map[string]struct{}, len(prop.Enum))
			for _, item := range prop.Enum {
				if item == "" || len(item) > MaxCapabilityEnumItemBytes || !matches(item) {
					return false
				}
				if _, dup := seenEnum[item]; dup {
					return false
				}
				seenEnum[item] = struct{}{}
			}
		}
		if len(prop.Default) > 0 {
			defVal, ok := parseStrictJSONString(prop.Default)
			if !ok || len(defVal) > MaxCapabilityStringBytes || !matches(defVal) {
				return false
			}
			if seenEnum != nil {
				if _, exists := seenEnum[defVal]; !exists {
					return false
				}
			}
		}
		return true
	case "integer":
		if prop.Enum != nil || prop.Pattern != nil || len(prop.MinLength) > 0 || len(prop.MaxLength) > 0 ||
			len(prop.Minimum) == 0 || len(prop.Maximum) == 0 {
			return false
		}
		minVal, okMin := parseStrictJSONInt64(prop.Minimum)
		maxVal, okMax := parseStrictJSONInt64(prop.Maximum)
		if !okMin || !okMax || minVal > maxVal {
			return false
		}
		if len(prop.Default) > 0 {
			defVal, ok := parseStrictJSONInt64(prop.Default)
			if !ok || defVal < minVal || defVal > maxVal {
				return false
			}
		}
		return true
	case "boolean":
		if prop.Enum != nil || prop.Pattern != nil || len(prop.MinLength) > 0 || len(prop.MaxLength) > 0 || len(prop.Minimum) > 0 || len(prop.Maximum) > 0 {
			return false
		}
		if len(prop.Default) > 0 && !isStrictJSONBool(prop.Default) {
			return false
		}
		return true
	default:
		return false
	}
}

func parseStrictJSONString(raw json.RawMessage) (string, bool) {
	b := bytes.TrimSpace(raw)
	if len(b) < 2 || b[0] != '"' {
		return "", false
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return "", false
	}
	return s, true
}

func parseStrictJSONInt64(raw json.RawMessage) (int64, bool) {
	b := bytes.TrimSpace(raw)
	if len(b) == 0 || b[0] == '+' {
		return 0, false
	}
	n, err := strconv.ParseInt(string(b), 10, 64)
	return n, err == nil
}

func isStrictJSONBool(raw json.RawMessage) bool {
	b := bytes.TrimSpace(raw)
	return bytes.Equal(b, []byte("true")) || bytes.Equal(b, []byte("false"))
}

// ValidateCapabilityManifests enforces per-device quotas, uniqueness, and total serialized byte limit.
func ValidateCapabilityManifests(list []CapabilityManifest) error {
	if len(list) == 0 {
		return nil
	}
	if len(list) > MaxCapabilitiesPerDevice {
		return fmt.Errorf("too many capabilities (%d > %d)", len(list), MaxCapabilitiesPerDevice)
	}
	seen := make(map[string]struct{}, len(list))
	for _, m := range list {
		if !m.Valid() {
			return fmt.Errorf("invalid capability manifest %q", m.Name)
		}
		if _, dup := seen[m.Name]; dup {
			return fmt.Errorf("duplicate capability %q", m.Name)
		}
		seen[m.Name] = struct{}{}
	}
	encoded, err := json.Marshal(list)
	if err != nil {
		return err
	}
	if len(encoded) > MaxDeviceCapabilitiesManifestBytes {
		return fmt.Errorf("capability manifest payload exceeds %d bytes", MaxDeviceCapabilitiesManifestBytes)
	}
	return nil
}

// ExtractCapabilityContractHash extracts the top-level contract_hash field from a
// normalized "cap.<name>" execution payload without decoding the full arguments map.
func ExtractCapabilityContractHash(rawArgs json.RawMessage) string {
	var envelope struct {
		ContractHash string `json:"contract_hash"`
	}
	if len(rawArgs) == 0 || json.Unmarshal(rawArgs, &envelope) != nil {
		return ""
	}
	return envelope.ContractHash
}

var (
	ErrCapabilityContractChanged = errors.New("device capability contract changed")
	ErrCapabilityHumanRequired   = errors.New("device capability requires human approval")
)

// VerifyCapabilityExecution verifies that a normalized "cap.<name>" payload still matches
// the target device's current manifest contract_hash (and human-approval requirement when enforced).
func VerifyCapabilityExecution(manifests []CapabilityManifest, tool string, rawArgs json.RawMessage, enforceApproval bool, source ApprovalSource) error {
	capName, ok := ParseCapabilityTool(tool)
	if !ok {
		return nil
	}
	manifest, found := FindCapability(manifests, capName)
	if !found {
		return ErrCapabilityContractChanged
	}
	hash := ExtractCapabilityContractHash(rawArgs)
	if !validLowerHex64(hash) || hash != manifest.ContractHash {
		return ErrCapabilityContractChanged
	}
	if enforceApproval && manifest.RequireApproval && source != ApprovalHuman {
		return ErrCapabilityHumanRequired
	}
	return nil
}
