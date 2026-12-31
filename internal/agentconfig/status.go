//go:build linux || windows || darwin

package agentconfig

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
)

const (
	statusName          = "status.json"
	statusVersion       = 1
	maxStatusErrorBytes = 512
)

var (
	// ErrStatusCorrupt means the protected receipt has invalid contents.
	ErrStatusCorrupt = errors.New("corrupt Agent status receipt")
	errStatusVersion = errors.New("Agent status receipt uses a newer version")
)

type StatusState string

const (
	StatusConnecting     StatusState = "connecting"
	StatusConnected      StatusState = "connected"
	StatusAuthRejected   StatusState = "auth_rejected"
	StatusDialError      StatusState = "dial_error"
	StatusHandshakeError StatusState = "handshake_error"
	StatusDisconnected   StatusState = "disconnected"
	StatusProtoMismatch  StatusState = "proto_mismatch"
)

// AgentLocalStatus is the private on-disk receipt for an Agent.
type AgentLocalStatus struct {
	Version    int         `json:"version"`
	DeviceID   string      `json:"device_id"`
	InstanceID string      `json:"instance_id"`
	HubWSURL   string      `json:"hub_ws_url"`
	TokenHash  string      `json:"token_hash"`
	BootID     string      `json:"boot_id"`
	State      StatusState `json:"state"`
	ConnID     uint64      `json:"conn_id,omitempty"`
	LastError  string      `json:"last_error,omitempty"`
	FirstAckAt string      `json:"first_ack_at,omitempty"`
	LastAckAt  string      `json:"last_ack_at,omitempty"`
	UpdatedAt  string      `json:"updated_at"`
}

// ReadStatus reads the protected receipt. It returns nil when none is present.
func (s *Store) ReadStatus() (*AgentLocalStatus, error) {
	return decodeStatus(s.readFile(statusName))
}

// InitStatus records a fresh boot. The instance ID survives subsequent boots
// and managed config resets. ACK history is scoped to the Hub
// and credential used for this boot.
func (s *Store) InitStatus(ctx context.Context, deviceID, hubWSURL, tokenHash string, now time.Time) (*AgentLocalStatus, error) {
	if !validStatusTarget(deviceID, hubWSURL, tokenHash) || now.IsZero() {
		return nil, errors.New("invalid Agent status target or initialization time")
	}
	unlock, err := s.prepareWrite(ctx, statusName)
	if err != nil {
		return nil, err
	}
	defer unlock()
	previous, err := decodeStatus(s.readLocked(statusName))
	if err != nil {
		return nil, err
	}
	next := &AgentLocalStatus{
		Version: statusVersion, DeviceID: deviceID, HubWSURL: hubWSURL, TokenHash: tokenHash,
		State: StatusConnecting, UpdatedAt: statusTime(now),
	}
	var boot [16]byte
	rand.Read(boot[:])
	next.BootID = hex.EncodeToString(boot[:])
	if previous == nil {
		next.InstanceID = newInstanceID()
	} else {
		if previous.DeviceID != deviceID {
			return nil, errors.New("Agent status belongs to a different device")
		}
		next.InstanceID = previous.InstanceID
		if previous.HubWSURL == hubWSURL && previous.TokenHash == tokenHash {
			next.FirstAckAt = previous.FirstAckAt
			next.LastAckAt = previous.LastAckAt
			next.LastError = previous.LastError
		}
	}
	return s.writeStatus(ctx, next)
}

// UpdateStatus applies a runtime update to the current boot under the status
// lock. The callback sets State, ConnID and a redacted LastError.
// An older boot cannot overwrite the receipt initialized by a new process.
func (s *Store) UpdateStatus(ctx context.Context, bootID string, now time.Time, update func(*AgentLocalStatus) error) (*AgentLocalStatus, error) {
	if !validLowerHex(bootID, 32) || now.IsZero() || update == nil {
		return nil, errors.New("invalid Agent status update")
	}
	unlock, err := s.prepareWrite(ctx, statusName)
	if err != nil {
		return nil, err
	}
	defer unlock()
	current, err := decodeStatus(s.readLocked(statusName))
	if err != nil {
		return nil, err
	}
	if current == nil || current.BootID != bootID {
		return nil, ErrConflict
	}
	next := *current
	if err := update(&next); err != nil {
		return nil, err
	}
	if next.Version != current.Version || next.DeviceID != current.DeviceID || next.InstanceID != current.InstanceID ||
		next.HubWSURL != current.HubWSURL || next.TokenHash != current.TokenHash || next.BootID != current.BootID {
		return nil, errors.New("Agent status update changed the boot identity")
	}
	next.FirstAckAt, next.LastAckAt = current.FirstAckAt, current.LastAckAt
	next.UpdatedAt = statusTime(now)
	if next.State == StatusConnected {
		next.LastError = ""
		// A Hub restart can reuse its connection ID.
		if next.FirstAckAt == "" {
			next.FirstAckAt = next.UpdatedAt
		}
		next.LastAckAt = next.UpdatedAt
	} else {
		next.ConnID = 0
		next.LastError = boundedStatusError(next.LastError)
	}
	return s.writeStatus(ctx, &next)
}

func (s *Store) writeStatus(ctx context.Context, status *AgentLocalStatus) (*AgentLocalStatus, error) {
	if err := status.validate(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(status)
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxBytes {
		return nil, errors.New("Agent status exceeds the size limit")
	}
	if err := s.replaceLocked(ctx, statusName, raw); err != nil {
		return nil, err
	}
	return status, nil
}

func decodeStatus(raw []byte, err error) (*AgentLocalStatus, error) {
	if err != nil || raw == nil {
		return nil, err
	}
	var status AgentLocalStatus
	if strictjson.DecodeBytes(raw, &status, strictjson.Options{}) != nil {
		var header struct {
			Version int `json:"version"`
		}
		if json.Unmarshal(raw, &header) == nil && header.Version > statusVersion {
			return nil, errStatusVersion
		}
		return nil, fmt.Errorf("%w: invalid JSON", ErrStatusCorrupt)
	}
	if status.Version > statusVersion {
		return nil, errStatusVersion
	}
	if err := status.validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrStatusCorrupt, err)
	}
	return &status, nil
}

func (s AgentLocalStatus) validate() error {
	if s.Version != statusVersion || !validStatusTarget(s.DeviceID, s.HubWSURL, s.TokenHash) ||
		!validInstanceID(s.InstanceID) || !validLowerHex(s.BootID, 32) || !validStatusTime(s.UpdatedAt) {
		return errors.New("invalid Agent status identity or version")
	}
	switch s.State {
	case StatusConnecting, StatusConnected, StatusAuthRejected, StatusDialError, StatusHandshakeError,
		StatusDisconnected, StatusProtoMismatch:
	default:
		return errors.New("invalid Agent status state")
	}
	hasAck := s.FirstAckAt != "" || s.LastAckAt != ""
	if hasAck && (!validStatusTime(s.FirstAckAt) || !validStatusTime(s.LastAckAt)) {
		return errors.New("invalid Agent status ACK timestamps")
	}
	if (s.ConnID != 0) != (s.State == StatusConnected) ||
		s.State == StatusConnected && (!hasAck || s.LastError != "") {
		return errors.New("invalid Agent status connection receipt")
	}
	if !validStatusError(s.LastError) {
		return errors.New("invalid Agent status error summary")
	}
	return nil
}

func statusTime(now time.Time) string { return now.UTC().Format(time.RFC3339Nano) }

func validStatusTime(value string) bool {
	_, err := time.Parse(time.RFC3339Nano, value)
	return err == nil
}

func validStatusTarget(deviceID, hubWSURL, tokenHash string) bool {
	u, err := url.Parse(hubWSURL)
	return device.ValidDeviceID(deviceID) && validLowerHex(tokenHash, 64) &&
		err == nil && (u.Scheme == "ws" || u.Scheme == "wss") &&
		u.Hostname() != "" && u.User == nil && u.RawQuery == "" && !u.ForceQuery &&
		u.Fragment == "" && !strings.ContainsRune(hubWSURL, '#')
}

func validLowerHex(value string, size int) bool {
	return len(value) == size && !strings.ContainsFunc(value, func(c rune) bool {
		return !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f')
	})
}

func newInstanceID() string {
	var uuid [16]byte
	rand.Read(uuid[:])
	uuid[6] = uuid[6]&0x0f | 0x40
	uuid[8] = uuid[8]&0x3f | 0x80
	raw := hex.EncodeToString(uuid[:])
	return raw[:8] + "-" + raw[8:12] + "-" + raw[12:16] + "-" + raw[16:20] + "-" + raw[20:]
}

func validInstanceID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' ||
		value[14] != '4' || !strings.ContainsRune("89ab", rune(value[19])) {
		return false
	}
	return validLowerHex(strings.ReplaceAll(value, "-", ""), 32)
}

func validStatusError(value string) bool {
	return len(value) <= maxStatusErrorBytes && !strings.ContainsFunc(value, unicode.IsControl)
}

func boundedStatusError(value string) string {
	value = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, value)
	return limits.TruncateValidUTF8(value, maxStatusErrorBytes)
}
