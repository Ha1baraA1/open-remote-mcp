package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
)

type ToolPolicy struct {
	DeviceID string `json:"device_id"`
	ToolName string `json:"tool_name"`
	ToolRule
}

// Each join has at most one match through a primary or unique key. The source
// row j is either a persisted job or the identity and target of a single call.
const toolCallAuthColumns = `st_epoch.value, (u.user_id IS NOT NULL), (oc.client_id IS NOT NULL), (pat.token_id IS NOT NULL)`

const toolCallAuthJoins = `
	JOIN system_state st_epoch ON st_epoch.key = 'token_epoch'
	LEFT JOIN users u ON u.user_id = j.owner_user_id AND u.status = 'active' AND u.token_epoch = j.user_epoch
	LEFT JOIN oauth_grants og ON j.auth_type = 'oauth' AND og.grant_id = j.grant_id AND og.client_id = j.client_id
		AND og.user_id = j.owner_user_id AND og.user_epoch = j.user_epoch AND og.revoked_at IS NULL
	LEFT JOIN oauth_clients oc ON oc.client_id = og.client_id AND oc.revoked_at IS NULL
	LEFT JOIN access_tokens pat ON j.auth_type = 'pat' AND pat.grant_id = j.grant_id AND ('pat:' || pat.token_id) = j.client_id
		AND pat.owner_user_id = j.owner_user_id AND pat.user_epoch = j.user_epoch AND pat.token_epoch = j.token_epoch
		AND pat.revoked_at IS NULL AND (pat.expires_at IS NULL OR pat.expires_at > $1)`

const toolCallGateFields = toolCallAuthColumns + `,
	st_pause.value, og.device_scope, pat.device_scope, pat.allowed_tools,
	d.enabled, d.owner_user_id, d.token_hash, d.disabled_tools_json, d.ask_tools_json, d.capabilities_json,
	COALESCE(tp_global.mode, ''), COALESCE(tp_global.on_timeout, ''), tp_global.sync_human_timeout_seconds, tp_global.async_human_timeout_seconds,
	COALESCE(tp_dev.mode, ''), COALESCE(tp_dev.on_timeout, ''), tp_dev.sync_human_timeout_seconds, tp_dev.async_human_timeout_seconds,
	st_defaults.value`

const toolCallGateColumns = `, ` + toolCallGateFields

const toolCallGateJoins = toolCallAuthJoins + `
	JOIN system_state st_pause ON st_pause.key = 'paused'
	LEFT JOIN system_state st_defaults ON st_defaults.key = 'approval_defaults'
	LEFT JOIN devices d ON d.id = j.device_id
	LEFT JOIN tool_policies tp_global ON tp_global.device_id = '*' AND tp_global.tool_name = j.tool_name
	LEFT JOIN tool_policies tp_dev ON tp_dev.device_id = j.device_id AND tp_dev.tool_name = j.tool_name`

const toolCallIdentityColumns = `CAST($2 AS TEXT) AS owner_user_id, CAST($3 AS BIGINT) AS user_epoch,
	CAST($4 AS BIGINT) AS token_epoch, CAST($5 AS TEXT) AS auth_type, CAST($6 AS TEXT) AS grant_id, CAST($7 AS TEXT) AS client_id`

type toolCallAuth struct {
	epoch       string
	activeUser  bool
	activeOAuth bool
	activePAT   bool
}

func (auth *toolCallAuth) scanArgs() []any {
	return []any{&auth.epoch, &auth.activeUser, &auth.activeOAuth, &auth.activePAT}
}

func validToolCallIdentity(call device.CallInfo) bool {
	return call.OwnerUserID != "" && call.UserEpoch >= 1 && call.TokenEpoch >= 0 && call.ClientID != "" &&
		call.GrantID != "" && (call.AuthType == "oauth" || call.AuthType == "pat")
}

func (auth toolCallAuth) verify(call device.CallInfo) error {
	if !validToolCallIdentity(call) || !auth.activeUser || !auth.activeOAuth && !auth.activePAT {
		return ErrInvalid
	}
	return checkAccessEpoch(auth.epoch, call.TokenEpoch)
}

type toolCallGate struct {
	auth             toolCallAuth
	paused           string
	oauthDeviceScope sql.NullString
	patDeviceScope   sql.NullString
	allowedTools     sql.NullString
	enabled          sql.NullBool
	deviceOwner      sql.NullString
	tokenHash        sql.NullString
	disabledTools    sql.NullString
	askTools         sql.NullString
	capabilities     sql.NullString
	global, override ToolRule
	defaults         sql.NullString
}

func (gate *toolCallGate) scanArgs() []any {
	return append(gate.auth.scanArgs(), &gate.paused, &gate.oauthDeviceScope, &gate.patDeviceScope, &gate.allowedTools,
		&gate.enabled, &gate.deviceOwner, &gate.tokenHash, &gate.disabledTools, &gate.askTools, &gate.capabilities,
		&gate.global.Mode, &gate.global.OnTimeout, &gate.global.SyncHumanTimeoutSeconds, &gate.global.AsyncHumanTimeoutSeconds,
		&gate.override.Mode, &gate.override.OnTimeout, &gate.override.SyncHumanTimeoutSeconds, &gate.override.AsyncHumanTimeoutSeconds,
		&gate.defaults)
}

// AuthenticateCall rechecks a PAT or OAuth authorization against both epochs.
func (s *Store) AuthenticateCall(ctx context.Context, call device.CallInfo) error {
	if !validToolCallIdentity(call) {
		return ErrInvalid
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()

	const query = `SELECT ` + toolCallAuthColumns + ` FROM (SELECT ` + toolCallIdentityColumns + `) j` + toolCallAuthJoins
	var auth toolCallAuth
	err = conn.QueryRowContext(ctx, query, time.Now().UnixNano(), call.OwnerUserID, call.UserEpoch, call.TokenEpoch,
		call.AuthType, call.GrantID, call.ClientID).Scan(auth.scanArgs()...)
	if err != nil {
		return err
	}
	return auth.verify(call)
}

// AuthenticateCallScope rechecks a PAT or OAuth authorization and returns its live DeviceScope.
func (s *Store) AuthenticateCallScope(ctx context.Context, call device.CallInfo) (device.DeviceScope, error) {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return device.DeviceScope{}, err
	}
	defer conn.Close()
	return s.authenticateCallScopeTx(ctx, conn, call, time.Now())
}

func (s *Store) authenticateCallScopeTx(ctx context.Context, q readTx, call device.CallInfo, now time.Time) (device.DeviceScope, error) {
	if !validToolCallIdentity(call) {
		return device.DeviceScope{}, ErrUnauthorized
	}
	const query = `SELECT ` + toolCallAuthColumns + `, og.device_scope, pat.device_scope FROM (SELECT ` + toolCallIdentityColumns + `) j` + toolCallAuthJoins
	var auth toolCallAuth
	var oauthScope, patScope sql.NullString
	scanDest := append(auth.scanArgs(), &oauthScope, &patScope)
	err := q.QueryRowContext(ctx, query, now.UnixNano(), call.OwnerUserID, call.UserEpoch, call.TokenEpoch,
		call.AuthType, call.GrantID, call.ClientID).Scan(scanDest...)
	if err != nil {
		return device.DeviceScope{}, err
	}
	if err := auth.verify(call); errors.Is(err, ErrInvalid) {
		return device.DeviceScope{}, ErrUnauthorized
	} else if err != nil {
		return device.DeviceScope{}, err
	}
	raw := patScope
	if call.AuthType == "oauth" {
		raw = oauthScope
	}
	if !raw.Valid {
		return device.DeviceScope{}, ErrUnauthorized
	}
	return device.ParseDeviceScope(raw.String)
}

// EvaluateToolCall reads the authorization, device and policies in one statement snapshot.
func (s *Store) EvaluateToolCall(ctx context.Context, target device.ResolvedTarget, tool string, call device.CallInfo) (device.PolicyDecision, error) {
	// Check PAT expiration after any wait for a pooled connection.
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return device.PolicyDecision{}, err
	}
	defer conn.Close()
	return s.evaluateToolCall(ctx, conn, target, tool, call, time.Now())
}

func (s *Store) evaluateToolCall(ctx context.Context, q readTx, target device.ResolvedTarget, tool string, call device.CallInfo, now time.Time) (device.PolicyDecision, error) {
	const query = `SELECT ` + toolCallGateFields + `
		FROM (SELECT ` + toolCallIdentityColumns + `, CAST($8 AS TEXT) AS device_id, CAST($9 AS TEXT) AS tool_name) j` + toolCallGateJoins
	var gate toolCallGate
	err := q.QueryRowContext(ctx, query, now.UnixNano(), call.OwnerUserID, call.UserEpoch, call.TokenEpoch,
		call.AuthType, call.GrantID, call.ClientID, target.DeviceID, tool).Scan(gate.scanArgs()...)
	if err != nil {
		return device.PolicyDecision{}, err
	}
	return s.evalToolCallGate(gate, target, tool, call)
}

func (gate toolCallGate) deny(tool string, source device.PolicySource, reason string) device.PolicyDecision {
	decision := device.EvaluateEffective(tool, gate.global.Mode, gate.override.Mode, false, false)
	decision.Mode, decision.Source, decision.DenyReason = device.ModeDeny, source, reason
	return decision
}

func (s *Store) evalToolCallGate(gate toolCallGate, target device.ResolvedTarget, tool string, call device.CallInfo) (device.PolicyDecision, error) {
	if err := gate.auth.verify(call); errors.Is(err, ErrInvalid) {
		return gate.deny(tool, device.SourceAuthGate, "revoked"), nil
	} else if err != nil {
		return device.PolicyDecision{}, err
	}
	if target.OwnerUserID != call.OwnerUserID || !gate.enabled.Valid || gate.deviceOwner.String != call.OwnerUserID ||
		target.TokenHash == "" || gate.tokenHash.String != target.TokenHash {
		return gate.deny(tool, device.SourceAuthGate, "device_changed"), nil
	}
	if !gate.enabled.Bool {
		return gate.deny(tool, device.SourceAuthGate, "device_disabled"), nil
	}
	paused, err := parsePaused(gate.paused)
	if err != nil {
		return device.PolicyDecision{}, err
	}
	if paused {
		return gate.deny(tool, device.SourceAuthGate, "paused"), nil
	}
	rawScope := gate.patDeviceScope
	if call.AuthType == "oauth" {
		rawScope = gate.oauthDeviceScope
	}
	if !rawScope.Valid {
		return gate.deny(tool, device.SourceAuthGate, "revoked"), nil
	}
	scope, err := device.ParseDeviceScope(rawScope.String)
	if err != nil {
		return device.PolicyDecision{}, err
	}
	if !scope.Allows(target.DeviceID) {
		return gate.deny(tool, device.SourcePATScope, "pat_scope"), nil
	}
	if call.AuthType == "pat" {
		permitted, err := patToolsAllow(gate.allowedTools, tool)
		if err != nil {
			return device.PolicyDecision{}, err
		}
		if !permitted {
			return gate.deny(tool, device.SourcePATScope, "pat_scope"), nil
		}
	}
	defaults, err := s.decodeApprovalDefaults(gate.defaults)
	if err != nil {
		return device.PolicyDecision{}, err
	}
	if capName, isCap := device.ParseCapabilityTool(tool); isCap {
		// A policy change after MCP preflight must not reveal whether a
		// replacement registration still declares the denied capability.
		if gate.override.Mode == string(device.ModeDeny) {
			return defaults.Evaluate(tool, gate.global, gate.override, false, false), nil
		}
		dbCaps, err := decodeStoredCapabilities(gate.capabilities.String)
		if err != nil {
			return device.PolicyDecision{}, err
		}
		dbManifest, dbFound := device.FindCapability(dbCaps, capName)
		localDeny := !dbFound
		localAsk := dbFound && dbManifest.RequireApproval
		// When bound to an online target, enforce the intersection with live capabilities too.
		if target.Info.Online {
			liveManifest, liveFound := device.FindCapability(target.Info.CapabilityManifests, capName)
			localDeny = localDeny || !liveFound
			localAsk = localAsk || (liveFound && liveManifest.RequireApproval)
		}
		return defaults.Evaluate(tool, gate.global, gate.override, localDeny, localAsk), nil
	}
	localDeny, err := toolListContains(gate.disabledTools.String, tool)
	if err != nil {
		return device.PolicyDecision{}, err
	}
	localAsk, err := toolListContains(gate.askTools.String, tool)
	if err != nil {
		return device.PolicyDecision{}, err
	}
	// A reconnect can persist new host facts before it publishes a route.
	// Keep both sets of restrictions when evaluating a bound connection.
	return defaults.Evaluate(tool, gate.global, gate.override,
		localDeny || slices.Contains(target.Info.Deny, tool),
		localAsk || slices.Contains(target.Info.Ask, tool)), nil
}

func toolListContains(raw, tool string) (bool, error) {
	var names []string
	if err := json.Unmarshal([]byte(raw), &names); err != nil {
		return false, err
	}
	return slices.Contains(names, tool), nil
}

func (s *Store) ToolPolicies(ctx context.Context) ([]ToolPolicy, error) {
	return toolPolicies(ctx, s.db, "TRUE")
}

const ownedPolicyFilter = `device_id = '*' OR EXISTS (
	SELECT 1 FROM devices d WHERE d.id = p.device_id AND d.owner_user_id = $1)`

func (s *Store) ToolPoliciesOwned(ctx context.Context, owner string) ([]ToolPolicy, error) {
	if owner == "" {
		return nil, ErrInvalid
	}
	return toolPolicies(ctx, s.db, ownedPolicyFilter, owner)
}

func toolPolicies(ctx context.Context, q readTx, filter string, args ...any) ([]ToolPolicy, error) {
	return appendRows(ctx, q, []ToolPolicy{}, func(row scanner) (ToolPolicy, error) {
		var p ToolPolicy
		err := row.Scan(&p.DeviceID, &p.ToolName, &p.Mode, &p.OnTimeout, &p.SyncHumanTimeoutSeconds, &p.AsyncHumanTimeoutSeconds)
		return p, err
	}, `SELECT device_id, tool_name, mode, on_timeout, sync_human_timeout_seconds, async_human_timeout_seconds
		FROM tool_policies p WHERE `+filter+` ORDER BY device_id, tool_name`, args...)
}

type PolicySnapshot struct {
	Devices  []Device
	Defaults ApprovalDefaults
	Rules    map[string]map[string]ToolRule
}

func indexPolicies(rows []ToolPolicy) map[string]map[string]ToolRule {
	rules := make(map[string]map[string]ToolRule)
	for _, row := range rows {
		if rules[row.DeviceID] == nil {
			rules[row.DeviceID] = make(map[string]ToolRule)
		}
		rules[row.DeviceID][row.ToolName] = row.ToolRule
	}
	return rules
}

// Empty owner selects only the global column. Each revision must describe a
// single snapshot, including the generation of a possibly recreated device.
func (s *Store) PolicySnapshot(ctx context.Context, owner string) (PolicySnapshot, error) {
	return readSnapshot(ctx, s, func(tx readTx) (PolicySnapshot, error) {
		defaults, err := s.approvalDefaults(ctx, tx)
		if err != nil {
			return PolicySnapshot{}, err
		}
		var devices []Device
		var rows []ToolPolicy
		if owner == "" {
			rows, err = toolPolicies(ctx, tx, `device_id = '*'`)
		} else {
			devices, err = appendRows(ctx, tx, []Device{}, scanDevice, `SELECT `+deviceColumns+` FROM devices WHERE owner_user_id = $1 ORDER BY id`, owner)
			if err != nil {
				return PolicySnapshot{}, err
			}
			rows, err = toolPolicies(ctx, tx, ownedPolicyFilter, owner)
		}
		if err != nil {
			return PolicySnapshot{}, err
		}
		return PolicySnapshot{Devices: devices, Defaults: defaults, Rules: indexPolicies(rows)}, nil
	})
}

type ToolRuleChange struct {
	ToolRule
	ExpectedRevision string
}

func (s *Store) SetToolRules(ctx context.Context, id string, rules map[string]ToolRule) error {
	changes := make(map[string]ToolRuleChange, len(rules))
	for tool, rule := range rules {
		changes[tool] = ToolRuleChange{ToolRule: rule}
	}
	_, err := s.setToolRules(ctx, DeviceRef{ID: id}, changes, "", nil)
	return err
}

func policyModes(modes map[string]string) map[string]ToolRuleChange {
	changes := make(map[string]ToolRuleChange, len(modes))
	for tool, mode := range modes {
		changes[tool] = ToolRuleChange{ToolRule: ToolRule{Mode: mode}}
	}
	return changes
}

func (s *Store) SetToolPolicies(ctx context.Context, id string, modes map[string]string) error {
	_, err := s.setToolRules(ctx, DeviceRef{ID: id}, policyModes(modes), "", nil)
	return err
}

func (s *Store) SetToolPoliciesOwned(ctx context.Context, id string, modes map[string]string, owner string) error {
	if owner == "" || id == "*" {
		return ErrInvalid
	}
	_, err := s.setToolRules(ctx, DeviceRef{ID: id}, policyModes(modes), owner, nil)
	return err
}

var ErrInvalidToolRule = errors.New("store: invalid tool rule")

// SetToolRulesForActor returns the previous rules for invalidating in-flight
// calls under the same policy gate as the committed mutation.
func (s *Store) SetToolRulesForActor(ctx context.Context, ref DeviceRef, changes map[string]ToolRuleChange, actor Actor) (PolicySnapshot, error) {
	actor.Admin = ref.ID == "*"
	return s.setToolRules(ctx, ref, changes, actor.UserID, &actor)
}

func (s *Store) setToolRules(ctx context.Context, ref DeviceRef, changes map[string]ToolRuleChange, owner string, actor *Actor) (PolicySnapshot, error) {
	id := ref.ID
	if id != "*" && !ValidDeviceID(id) || len(changes) == 0 {
		return PolicySnapshot{}, ErrInvalid
	}
	for name, change := range changes {
		if !change.valid(id, name) || actor != nil && (strings.TrimSpace(change.ExpectedRevision) == "" || len(change.ExpectedRevision) > 256) {
			return PolicySnapshot{}, ErrInvalidToolRule
		}
	}
	names := slices.Sorted(maps.Keys(changes))
	var previous PolicySnapshot
	err := s.updateAs(ctx, authzExclusive, actor, func(tx *sql.Tx, now time.Time) error {
		if id != "*" {
			switch {
			case actor != nil:
				if err := s.lockDevice(ctx, tx, ref, owner, ""); err != nil {
					return err
				}
			case owner != "":
				if _, err := activeUserEpochTx(ctx, tx, owner); err != nil {
					return err
				}
				if err := s.requireDeviceOwnerTx(ctx, tx, id, owner); err != nil {
					return err
				}
			default:
				var exists bool
				if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM devices WHERE id = $1)`, id).Scan(&exists); err != nil {
					return err
				}
				if !exists {
					return ErrInvalid
				}
			}
		}
		defaults, err := s.approvalDefaults(ctx, tx)
		if err != nil {
			return err
		}
		rows, err := toolPolicies(ctx, tx, `tool_name = ANY($1) AND ($2 = '*' OR device_id IN ('*', $2))`, names, id)
		if err != nil {
			return err
		}
		rules := indexPolicies(rows)
		previous = PolicySnapshot{Defaults: defaults, Rules: rules}
		var requiresReauth, deniedOverride bool
		for _, tool := range names {
			change := changes[tool]
			global := rules["*"][tool]
			var override ToolRule
			if id != "*" {
				override = rules[id][tool]
			}
			if actor != nil && change.ExpectedRevision != defaults.PolicyRevision(ref, tool, global, override) {
				return ErrConflict
			}
			old := defaults.Evaluate(tool, global, override, false, false)
			if id == "*" {
				global = change.ToolRule
			} else {
				override = change.ToolRule
				deniedOverride = deniedOverride || !device.IsCapabilityTool(tool) && global.Mode == "deny" && override.Mode != "" && override.Mode != "deny"
			}
			requiresReauth = requiresReauth || relaxesPolicy(old, defaults.Evaluate(tool, global, override, false, false))
		}
		if deniedOverride {
			return ErrDenied
		}
		// A global deadline can shorten a device's timeout-to-allow even
		// when the global mode itself is unchanged or more restrictive.
		if id == "*" && actor != nil && !requiresReauth {
			for _, p := range rows {
				if p.DeviceID == "*" {
					continue
				}
				old := defaults.Evaluate(p.ToolName, rules["*"][p.ToolName], p.ToolRule, false, false)
				next := defaults.Evaluate(p.ToolName, changes[p.ToolName].ToolRule, p.ToolRule, false, false)
				if relaxesPolicy(old, next) {
					requiresReauth = true
					break
				}
			}
		}
		if actor != nil && requiresReauth {
			actor.RequireReauth = true
			if err := s.verifyActorTx(ctx, tx, *actor, now, false); err != nil {
				return err
			}
		}
		for _, tool := range names {
			rule := changes[tool].ToolRule
			if rule == (ToolRule{}) {
				_, err = tx.ExecContext(ctx, `DELETE FROM tool_policies WHERE device_id = $1 AND tool_name = $2`, id, tool)
			} else {
				_, err = tx.ExecContext(ctx, `INSERT INTO tool_policies
					(device_id, tool_name, mode, on_timeout, sync_human_timeout_seconds, async_human_timeout_seconds)
					VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (device_id, tool_name)
					DO UPDATE SET mode = excluded.mode, on_timeout = excluded.on_timeout,
						sync_human_timeout_seconds = excluded.sync_human_timeout_seconds,
						async_human_timeout_seconds = excluded.async_human_timeout_seconds`,
					id, tool, rule.Mode, rule.OnTimeout, rule.SyncHumanTimeoutSeconds, rule.AsyncHumanTimeoutSeconds)
			}
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return PolicySnapshot{}, err
	}
	return previous, nil
}
