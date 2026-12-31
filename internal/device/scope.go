package device

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"maps"
	"reflect"

	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
)

const (
	DeviceScopeAll      = "all"
	DeviceScopeSelected = "selected"

	VisibilityInherit = "inherit"
	VisibilityVisible = "visible"
	VisibilityHidden  = "hidden"
)

type DeviceScope struct {
	Mode    string                     `json:"mode"`
	Devices map[string]DeviceScopeRule `json:"devices"`
}

type DeviceScopeRule struct {
	Visibility string `json:"visibility"`
}

var DeviceScopeFields = strictjson.FieldRules{
	reflect.TypeFor[DeviceScope](): {
		"mode":    strictjson.Required,
		"devices": strictjson.Required,
	},
	reflect.TypeFor[DeviceScopeRule](): {
		"visibility": strictjson.Required,
	},
}

func AllDevicesScope() DeviceScope {
	return DeviceScope{
		Mode:    DeviceScopeAll,
		Devices: map[string]DeviceScopeRule{},
	}
}

func SelectedDevicesScope(ids ...string) DeviceScope {
	devices := make(map[string]DeviceScopeRule, len(ids))
	for _, id := range ids {
		devices[id] = DeviceScopeRule{Visibility: VisibilityInherit}
	}
	return DeviceScope{
		Mode:    DeviceScopeSelected,
		Devices: devices,
	}
}

func ParseDeviceScope(raw string) (DeviceScope, error) {
	var scope DeviceScope
	err := strictjson.DecodeBytes([]byte(raw), &scope, strictjson.Options{
		MaxDepth:               3,
		RequireExactFieldNames: true,
		FieldRules:             DeviceScopeFields,
	})
	if err != nil {
		return DeviceScope{}, err
	}
	return scope.Normalize()
}

func (s DeviceScope) Validate() error {
	switch s.Mode {
	case DeviceScopeAll, DeviceScopeSelected:
	default:
		return fmt.Errorf("invalid device scope mode %q", s.Mode)
	}
	if s.Devices == nil {
		return errors.New("missing device scope rules")
	}
	for id, rule := range s.Devices {
		if !ValidDeviceID(id) {
			return fmt.Errorf("invalid device ID %q", id)
		}
		switch rule.Visibility {
		case VisibilityInherit, VisibilityVisible, VisibilityHidden:
		default:
			return fmt.Errorf("invalid device visibility %q", rule.Visibility)
		}
	}
	return nil
}

func (s DeviceScope) Normalize() (DeviceScope, error) {
	if err := s.Validate(); err != nil {
		return DeviceScope{}, err
	}
	devices := make(map[string]DeviceScopeRule, len(s.Devices))
	for id, rule := range s.Devices {
		if s.Mode == DeviceScopeAll && rule.Visibility == VisibilityInherit {
			continue
		}
		devices[id] = DeviceScopeRule{Visibility: rule.Visibility}
	}
	return DeviceScope{
		Mode:    s.Mode,
		Devices: devices,
	}, nil
}

func (s DeviceScope) JSON() (string, error) {
	normalized, err := s.Normalize()
	if err != nil {
		return "", err
	}
	// Normalized DeviceScope contains only strings and a string-keyed map.
	raw, _ := json.Marshal(normalized)
	return string(raw), nil
}

func (s DeviceScope) Allows(deviceID string) bool {
	if !ValidDeviceID(deviceID) {
		return false
	}
	switch s.Mode {
	case DeviceScopeAll:
		return true
	case DeviceScopeSelected:
		_, ok := s.Devices[deviceID]
		return ok
	default:
		return false
	}
}

func (s DeviceScope) Visible(deviceID string, defaultHidden bool) bool {
	if !s.Allows(deviceID) {
		return false
	}
	rule, ok := s.Devices[deviceID]
	if !ok || rule.Visibility == VisibilityInherit {
		return !defaultHidden
	}
	switch rule.Visibility {
	case VisibilityVisible:
		return true
	case VisibilityHidden:
		return false
	default:
		return false
	}
}

func (s DeviceScope) RemoveDevice(deviceID string) (DeviceScope, bool) {
	if _, ok := s.Devices[deviceID]; !ok {
		return s, false
	}
	devices := make(map[string]DeviceScopeRule, max(0, len(s.Devices)-1))
	for id, rule := range s.Devices {
		if id != deviceID {
			devices[id] = rule
		}
	}
	return DeviceScope{
		Mode:    s.Mode,
		Devices: devices,
	}, true
}

func (s DeviceScope) Equal(other DeviceScope) bool {
	return s.Mode == other.Mode && maps.Equal(s.Devices, other.Devices)
}

func (s DeviceScope) ExpandsAccessOver(previous DeviceScope) bool {
	if previous.Mode == DeviceScopeSelected && s.Mode == DeviceScopeAll {
		return true
	}
	if previous.Mode == DeviceScopeSelected && s.Mode == DeviceScopeSelected {
		for id := range s.Devices {
			if _, ok := previous.Devices[id]; !ok {
				return true
			}
		}
	}
	return false
}

func writeLengthPrefixed(h hash.Hash, s string) {
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], uint64(len(s)))
	_, _ = h.Write(size[:])
	_, _ = h.Write([]byte(s))
}

// ScopeRevision computes an opaque revision bound to credential kind, resource ID,
// active grant ID, and canonical normalized DeviceScope.
// Precondition: scope is normalized (via ParseDeviceScope, AllDevicesScope, SelectedDevicesScope, or Normalize).
func ScopeRevision(kind, resourceID, grantID string, scope DeviceScope) string {
	raw, _ := json.Marshal(scope)
	h := sha256.New()
	writeLengthPrefixed(h, kind)
	writeLengthPrefixed(h, resourceID)
	writeLengthPrefixed(h, grantID)
	writeLengthPrefixed(h, string(raw))
	sum := h.Sum(nil)
	return "srev_" + base64.RawURLEncoding.EncodeToString(sum[:])
}

func GrantScopeRevision(grantID string, scope DeviceScope) string {
	return ScopeRevision("grant", grantID, grantID, scope)
}

func AccessTokenScopeRevision(tokenID, grantID string, scope DeviceScope) string {
	return ScopeRevision("token", tokenID, grantID, scope)
}
