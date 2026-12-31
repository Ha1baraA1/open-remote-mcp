package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
)

type ApprovalDefaults struct {
	SyncHumanTimeoutSeconds  int `json:"syncHumanTimeoutSeconds"`
	AsyncHumanTimeoutSeconds int `json:"asyncHumanTimeoutSeconds"`
}

const maxSyncHumanTimeoutSeconds = 90

func (d ApprovalDefaults) valid() bool {
	return d.SyncHumanTimeoutSeconds >= 1 && d.SyncHumanTimeoutSeconds <= maxSyncHumanTimeoutSeconds &&
		d.AsyncHumanTimeoutSeconds >= 1 && d.AsyncHumanTimeoutSeconds <= limits.JobMaxApprovalTTLSeconds
}

func (s *Store) decodeApprovalDefaults(raw sql.NullString) (ApprovalDefaults, error) {
	if !raw.Valid {
		return ApprovalDefaults{maxSyncHumanTimeoutSeconds, s.approvalTTLSeconds}, nil
	}
	var defaults ApprovalDefaults
	if err := strictjson.DecodeBytes([]byte(raw.String), &defaults, strictjson.Options{RequireExactFieldNames: true}); err != nil || !defaults.valid() {
		return ApprovalDefaults{}, errors.New("invalid stored approval defaults")
	}
	return defaults, nil
}

func (s *Store) approvalDefaults(ctx context.Context, q rowQueryer) (ApprovalDefaults, error) {
	var raw sql.NullString
	if err := q.QueryRowContext(ctx, `SELECT (SELECT value FROM system_state WHERE key = 'approval_defaults')`).Scan(&raw); err != nil {
		return ApprovalDefaults{}, err
	}
	return s.decodeApprovalDefaults(raw)
}

// Only public policy inputs participate in edit revisions, never credentials.
func (d ApprovalDefaults) PolicyRevision(ref DeviceRef, tool string, global, override ToolRule) string {
	raw, _ := json.Marshal(struct {
		Scope            DeviceRef
		Tool             string
		Global, Override ToolRule
		Defaults         ApprovalDefaults
	}{ref, tool, global, override, d})
	digest := sha256.Sum256(raw)
	return "prev_" + base64.RawURLEncoding.EncodeToString(digest[:])
}

func (d ApprovalDefaults) revision() string {
	return d.PolicyRevision(DeviceRef{}, "", ToolRule{}, ToolRule{})
}

func (s *Store) ApprovalDefaults(ctx context.Context) (ApprovalDefaults, string, error) {
	d, err := s.approvalDefaults(ctx, s.db)
	if err != nil {
		return ApprovalDefaults{}, "", err
	}
	return d, d.revision(), nil
}

func (s *Store) SetApprovalDefaultsForActor(ctx context.Context, expected string, defaults ApprovalDefaults, actor Actor) error {
	if !defaults.valid() || expected == "" {
		return ErrInvalid
	}
	// All instance settings require reauth, including shorter inherited allow deadlines.
	actor.Admin, actor.RequireReauth = true, true
	return s.updateAs(ctx, authzExclusive, &actor, func(tx *sql.Tx, now time.Time) error {
		current, err := s.approvalDefaults(ctx, tx)
		if err != nil {
			return err
		}
		if current.revision() != expected {
			return ErrConflict
		}
		raw, _ := json.Marshal(defaults)
		_, err = tx.ExecContext(ctx, `INSERT INTO system_state (key, value, updated_at) VALUES ('approval_defaults', $1, $2)
			ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`, string(raw), now.UnixNano())
		return err
	})
}

type ToolRule struct {
	Mode                     string `json:"mode"`
	OnTimeout                string `json:"onTimeout,omitempty"`
	SyncHumanTimeoutSeconds  *int   `json:"syncHumanTimeoutSeconds"`
	AsyncHumanTimeoutSeconds *int   `json:"asyncHumanTimeoutSeconds"`
}

func (r ToolRule) valid(scope, tool string) bool {
	if !device.ValidDeviceOperation(tool) || r.Mode != "auto" && r.OnTimeout != "" {
		return false
	}
	if scope == "*" && device.IsCapabilityTool(tool) {
		return false
	}
	if v := r.SyncHumanTimeoutSeconds; v != nil && (*v < 1 || *v > maxSyncHumanTimeoutSeconds) {
		return false
	}
	if v := r.AsyncHumanTimeoutSeconds; v != nil && (*v < 1 || *v > limits.JobMaxApprovalTTLSeconds) {
		return false
	}
	switch r.Mode {
	case "":
		return scope != "*" || r == (ToolRule{})
	case "allow", "deny":
		return r.SyncHumanTimeoutSeconds == nil && r.AsyncHumanTimeoutSeconds == nil
	case "ask":
		return true
	case "auto":
		return !device.IsAutoApprovalHardBlocked(tool) && (r.OnTimeout == "allow" || r.OnTimeout == "deny")
	default:
		return false
	}
}

// Each deadline inherits independently of the mode and timeout action.
// Capabilities ("cap.<name>") ignore global defaults and default to ModeAsk.
func (d ApprovalDefaults) Evaluate(tool string, global, override ToolRule, deny, ask bool) device.PolicyDecision {
	if device.IsCapabilityTool(tool) {
		p := device.EvaluateEffective(tool, "", override.Mode, deny, ask)
		if p.Mode == device.ModeAuto {
			p.OnTimeout = override.OnTimeout
		}
		if override.SyncHumanTimeoutSeconds != nil {
			d.SyncHumanTimeoutSeconds = *override.SyncHumanTimeoutSeconds
		}
		if override.AsyncHumanTimeoutSeconds != nil {
			d.AsyncHumanTimeoutSeconds = *override.AsyncHumanTimeoutSeconds
		}
		p.SyncHumanTimeoutSeconds = d.SyncHumanTimeoutSeconds
		p.AsyncHumanTimeoutSeconds = d.AsyncHumanTimeoutSeconds
		return p
	}
	p := device.EvaluateEffective(tool, global.Mode, override.Mode, deny, ask)
	if p.Mode == device.ModeAuto {
		p.OnTimeout = global.OnTimeout
		if override.Mode != "" {
			p.OnTimeout = override.OnTimeout
		}
	}
	for _, r := range [...]ToolRule{global, override} {
		if r.SyncHumanTimeoutSeconds != nil {
			d.SyncHumanTimeoutSeconds = *r.SyncHumanTimeoutSeconds
		}
		if r.AsyncHumanTimeoutSeconds != nil {
			d.AsyncHumanTimeoutSeconds = *r.AsyncHumanTimeoutSeconds
		}
	}
	p.SyncHumanTimeoutSeconds = d.SyncHumanTimeoutSeconds
	p.AsyncHumanTimeoutSeconds = d.AsyncHumanTimeoutSeconds
	return p
}

func relaxesPolicy(old, next device.PolicyDecision) bool {
	return device.PolicyRank(next.Mode) < device.PolicyRank(old.Mode) ||
		old.Mode == device.ModeAuto && next.Mode == device.ModeAuto && next.OnTimeout == "allow" &&
			(old.OnTimeout != "allow" || old.SyncHumanTimeoutSeconds > next.SyncHumanTimeoutSeconds ||
				old.AsyncHumanTimeoutSeconds > next.AsyncHumanTimeoutSeconds)
}
