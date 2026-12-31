package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Ha1baraA1/open-remote-mcp/internal/autoreview"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
)

const (
	approvalKeyDomain    = "approval-upstream"
	approvalKeyField     = "api_key"
	maxApprovalUpstreams = 32
	maxApprovalRuleSets  = 32
)

func approvalKeyIdentity(id string) string { return "approval_upstream:" + id }

type ApprovalUpstreamInfo struct {
	ID               string  `json:"id"`
	Name             string  `json:"name"`
	Protocol         string  `json:"protocol"`
	BaseURL          string  `json:"baseUrl"`
	Model            string  `json:"model"`
	TimeoutSeconds   int     `json:"timeoutSeconds"`
	RuleSetID        *string `json:"ruleSetId"`
	APIKeyConfigured bool    `json:"apiKeyConfigured"`
	Active           bool    `json:"active"`
}

type ApprovalRuleSet struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Instructions string `json:"instructions"`
}

type ApprovalUpstreamList struct {
	Items    []ApprovalUpstreamInfo `json:"items"`
	RuleSets []ApprovalRuleSet      `json:"ruleSets"`
	Revision string                 `json:"revision"`
}

type ApprovalUpstreamUpdate struct {
	ExpectedRevision string
	Save             *ApprovalUpstreamChange
	ActiveID         *string
	DeleteID         *string
	SaveRuleSet      *ApprovalRuleSet
	DeleteRuleSetID  *string
}

type ApprovalUpstreamChange struct {
	ID                string
	Name              string
	Protocol          string
	BaseURL           string
	Model             string
	TimeoutSeconds    int
	RuleSetID         *string `json:"ruleSetId"`
	APIKey            *string `json:"-"` // nil preserves the key, an empty string removes it.
	Active            bool
	AllowInsecureHTTP bool
}

func validApprovalModel(model string) bool {
	return model != "" && strings.IndexFunc(model, unicode.IsControl) == -1
}

func validApprovalName(name string) bool {
	return name != "" && utf8.RuneCountInString(name) <= limits.MaxApprovalRuleNameRunes && strings.IndexFunc(name, unicode.IsControl) == -1
}

func approvalInstructions(raw string) (string, error) {
	text := strings.TrimSpace(raw)
	if text == "" || utf8.RuneCountInString(text) > limits.MaxGlobalApprovalRuleRunes || strings.IndexFunc(raw, func(r rune) bool {
		return unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t'
	}) != -1 {
		return "", ErrInvalid
	}
	return text, nil
}

func (r *ApprovalRuleSet) normalize() error {
	r.Name = strings.TrimSpace(r.Name)
	if !validApprovalName(r.Name) {
		return ErrInvalid
	}
	var err error
	r.Instructions, err = approvalInstructions(r.Instructions)
	return err
}

func (v *ApprovalUpstreamInfo) normalize() error {
	switch v.Protocol {
	case autoreview.OpenAIChatCompletions, autoreview.OpenAIResponses, autoreview.AnthropicMessages:
	default:
		return ErrInvalid
	}
	baseURL, err := autoreview.NormalizeBaseURL(v.BaseURL)
	if err != nil {
		return ErrInvalid
	}
	v.BaseURL, v.Model, v.Name = baseURL, strings.TrimSpace(v.Model), strings.TrimSpace(v.Name)
	if !validApprovalName(v.Name) || !validApprovalModel(v.Model) || v.TimeoutSeconds < 1 || v.TimeoutSeconds > 15 ||
		v.RuleSetID != nil && strings.TrimSpace(*v.RuleSetID) == "" {
		return ErrInvalid
	}
	return nil
}

func (v ApprovalUpstreamInfo) config(instructions string) autoreview.Config {
	return autoreview.Config{Protocol: v.Protocol, BaseURL: v.BaseURL, Model: v.Model,
		TimeoutSeconds: v.TimeoutSeconds, AdditionalInstructions: instructions}
}

func (s *Store) ApprovalUpstreams(ctx context.Context, owner string) (ApprovalUpstreamList, error) {
	var list ApprovalUpstreamList
	err := s.view(ctx, func(q readTx) error {
		var err error
		list, err = approvalUpstreams(ctx, q, owner)
		return err
	})
	return list, err
}

// The list revision serializes the owner's edits. Only the selected row's
// revision fences its in-flight requests, so editing an idle profile is safe.
func approvalUpstreams(ctx context.Context, q readTx, owner string) (ApprovalUpstreamList, error) {
	if owner == "" {
		return ApprovalUpstreamList{}, ErrInvalid
	}
	digest := sha256.New()
	digest.Write([]byte(owner))
	items, err := appendRows(ctx, q, []ApprovalUpstreamInfo{}, func(row scanner) (ApprovalUpstreamInfo, error) {
		var v ApprovalUpstreamInfo
		var revision string
		if err := row.Scan(&v.ID, &v.Name, &v.Protocol, &v.BaseURL, &v.Model, &v.TimeoutSeconds, &v.RuleSetID,
			&v.APIKeyConfigured, &v.Active, &revision); err != nil {
			return v, err
		}
		digest.Write([]byte("\x00" + revision))
		err := v.normalize()
		return v, err
	}, `SELECT id, name, protocol, base_url, model, timeout_seconds, rule_set_id, api_key_enc <> '', active, revision
		FROM approval_upstream WHERE owner_user_id = $1 ORDER BY name, id`, owner)
	if err != nil {
		return ApprovalUpstreamList{}, err
	}
	rules, err := appendRows(ctx, q, []ApprovalRuleSet{}, func(row scanner) (ApprovalRuleSet, error) {
		var rule ApprovalRuleSet
		var revision string
		if err := row.Scan(&rule.ID, &rule.Name, &rule.Instructions, &revision); err != nil {
			return rule, err
		}
		digest.Write([]byte("\x01" + revision))
		err := rule.normalize()
		return rule, err
	}, `SELECT id, name, instructions, revision FROM approval_rule_set WHERE owner_user_id = $1 ORDER BY name, id`, owner)
	if err != nil {
		return ApprovalUpstreamList{}, err
	}
	return ApprovalUpstreamList{Items: items, RuleSets: rules, Revision: base64.RawURLEncoding.EncodeToString(digest.Sum(nil))}, nil
}

func (s *Store) ActiveApprovalModel(ctx context.Context, owner string) (string, error) {
	var model string
	err := s.db.QueryRowContext(ctx, `SELECT model FROM approval_upstream WHERE owner_user_id = $1 AND active`, owner).Scan(&model)
	if err != nil {
		return "", onNoRows(err, nil)
	}
	model = strings.TrimSpace(model)
	if !validApprovalModel(model) {
		return "", ErrInvalid
	}
	return model, nil
}

func approvalUpstreamRevision(ctx context.Context, q rowQueryer, owner string) (string, error) {
	var revision string
	err := q.QueryRowContext(ctx, `SELECT revision FROM approval_upstream WHERE owner_user_id = $1 AND active`, owner).Scan(&revision)
	return revision, onNoRows(err, nil)
}

func (s *Store) openApprovalKey(id, encrypted string) (string, error) {
	ring := s.secretRing.Load()
	if ring == nil {
		return "", ErrConfigEncryptionKeyRequired
	}
	key, _, err := ring.Open(approvalKeyDomain, approvalKeyIdentity(id), approvalKeyField, encrypted)
	if err != nil {
		return "", configEncryptionError(err)
	}
	return string(key), nil
}

// ApprovalUpstream opens only the requesting owner's selected credential.
func (s *Store) ApprovalUpstream(ctx context.Context, owner string) (*autoreview.Config, error) {
	cfg, _, err := s.ApprovalUpstreamForDevice(ctx, owner, "")
	return cfg, err
}

// ApprovalUpstreamForDevice opens the requesting owner's selected credential
// together with the target device's current-generation review rules in one
// PostgreSQL MVCC snapshot so review rules and upstream revision cannot drift.
func (s *Store) ApprovalUpstreamForDevice(ctx context.Context, owner, deviceID string) (*autoreview.Config, string, error) {
	if owner == "" {
		return nil, "", ErrInvalid
	}
	var v ApprovalUpstreamInfo
	var encrypted, revision, instructions, deviceRules string
	err := s.db.QueryRowContext(ctx, `SELECT u.id, u.name, u.protocol, u.base_url, u.model, u.timeout_seconds,
			u.rule_set_id, CASE WHEN u.rule_set_id IS NULL THEN '' ELSE r.instructions END,
			u.api_key_enc, u.revision, COALESCE(dr.instructions, '')
		FROM approval_upstream u
		LEFT JOIN approval_rule_set r ON r.owner_user_id = u.owner_user_id AND r.id = u.rule_set_id
		LEFT JOIN device_review_rules dr ON $2 <> '' AND dr.owner_user_id = u.owner_user_id AND dr.device_id = $2
			AND EXISTS (SELECT 1 FROM devices d WHERE d.id = dr.device_id AND d.owner_user_id = dr.owner_user_id AND d.generation = dr.generation)
		WHERE u.owner_user_id = $1 AND u.active`, owner, deviceID).
		Scan(&v.ID, &v.Name, &v.Protocol, &v.BaseURL, &v.Model, &v.TimeoutSeconds, &v.RuleSetID, &instructions, &encrypted, &revision, &deviceRules)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	if err := v.normalize(); err != nil {
		return nil, "", err
	}
	if v.RuleSetID != nil {
		instructions, err = approvalInstructions(instructions)
		if err != nil {
			return nil, "", err
		}
	}
	if deviceRules != "" {
		deviceRules, err = NormalizeDeviceReviewRules(deviceRules)
		if err != nil {
			return nil, "", ErrInvalid
		}
	}
	cfg := v.config(instructions)
	cfg.Revision = revision
	if encrypted != "" {
		cfg.APIKey, err = s.openApprovalKey(v.ID, encrypted)
		if err != nil {
			return nil, "", err
		}
	}
	return &cfg, deviceRules, nil
}

type approvalDraft struct {
	info         ApprovalUpstreamInfo
	instructions string
	wasActive    bool
	retainedKey  string // Ciphertext for the unchanged target only.
}

// The caller holds the authorization gate and the secret rotation lock.
func (s *Store) prepareApprovalUpstream(ctx context.Context, tx *sql.Tx, owner string, list ApprovalUpstreamList, input ApprovalUpstreamChange) (approvalDraft, error) {
	v := ApprovalUpstreamInfo{ID: input.ID, Name: input.Name, Protocol: input.Protocol, BaseURL: input.BaseURL,
		Model: input.Model, TimeoutSeconds: input.TimeoutSeconds, Active: input.Active, RuleSetID: input.RuleSetID}
	if err := v.normalize(); err != nil || strings.HasPrefix(v.BaseURL, "http://") != input.AllowInsecureHTTP {
		return approvalDraft{}, ErrInvalid
	}
	var prev ApprovalUpstreamInfo
	var duplicate bool
	for _, item := range list.Items {
		if item.ID == v.ID {
			prev = item
		} else if item.Name == v.Name {
			duplicate = true
		}
	}
	if v.ID != "" && prev.ID == "" {
		return approvalDraft{}, ErrNotFound
	}
	if duplicate {
		return approvalDraft{}, ErrConflict
	}
	if v.ID == "" && len(list.Items) >= maxApprovalUpstreams {
		return approvalDraft{}, ErrInvalid
	}
	draft := approvalDraft{info: v, wasActive: prev.Active}
	if v.RuleSetID != nil {
		for _, rule := range list.RuleSets {
			if rule.ID == *v.RuleSetID {
				draft.instructions = rule.Instructions
				break
			}
		}
		if draft.instructions == "" {
			return approvalDraft{}, ErrNotFound
		}
	}
	changed := prev.Protocol != v.Protocol || prev.BaseURL != v.BaseURL
	if input.APIKey != nil {
		key := *input.APIKey
		if strings.TrimSpace(key) != key || strings.IndexFunc(key, unicode.IsControl) != -1 {
			return approvalDraft{}, ErrInvalid
		}
		if key == "" || !changed {
			return draft, nil
		}
	}
	if !prev.APIKeyConfigured {
		return draft, nil
	}
	if changed && input.APIKey == nil {
		return approvalDraft{}, ErrInvalid
	}
	var encrypted string
	if err := tx.QueryRowContext(ctx, `SELECT api_key_enc FROM approval_upstream WHERE owner_user_id=$1 AND id=$2`,
		owner, prev.ID).Scan(&encrypted); err != nil {
		return approvalDraft{}, err
	}
	if changed {
		key, err := s.openApprovalKey(prev.ID, encrypted)
		if err != nil {
			return approvalDraft{}, err
		}
		if *input.APIKey == key {
			return approvalDraft{}, ErrInvalid
		}
	} else {
		draft.retainedKey = encrypted
	}
	return draft, nil
}

// PreviewApprovalUpstream snapshots a draft for one test without selecting or saving it.
func (s *Store) PreviewApprovalUpstream(ctx context.Context, change ApprovalUpstreamChange, expectedRevision string, draftInstructions *string, actor Actor) (autoreview.Config, error) {
	if draftInstructions != nil && change.RuleSetID != nil {
		return autoreview.Config{}, ErrInvalid
	}
	actor.RequireReauth = true
	plan := txPlan{Locks: []lockReq{{lockAuthzGate, modeShared}, {lockConfigSecrets, modeShared}}}
	var cfg autoreview.Config
	err := s.updateAs(ctx, plan, &actor, func(tx *sql.Tx, _ time.Time) error {
		list, err := approvalUpstreams(ctx, tx, actor.UserID)
		if err != nil {
			return err
		}
		if expectedRevision != list.Revision {
			return ErrConflict
		}
		draft, err := s.prepareApprovalUpstream(ctx, tx, actor.UserID, list, change)
		if err != nil {
			return err
		}
		if draftInstructions != nil {
			draft.instructions, err = approvalInstructions(*draftInstructions)
			if err != nil {
				return err
			}
		}
		cfg = draft.info.config(draft.instructions)
		if change.APIKey != nil {
			cfg.APIKey = *change.APIKey
		} else if draft.retainedKey != "" {
			cfg.APIKey, err = s.openApprovalKey(draft.info.ID, draft.retainedKey)
		}
		return err
	})
	if err != nil {
		return autoreview.Config{}, err
	}
	return cfg, nil
}

func (s *Store) SetApprovalUpstreamsForActor(ctx context.Context, change ApprovalUpstreamUpdate, actor Actor) (ApprovalUpstreamList, error) {
	actor.RequireReauth = true
	plan := txPlan{Locks: []lockReq{{lockAuthzGate, modeExclusive}, {lockConfigSecrets, modeShared}}}
	var saved ApprovalUpstreamList
	err := s.updateAs(ctx, plan, &actor, func(tx *sql.Tx, _ time.Time) error {
		owner := actor.UserID
		list, err := approvalUpstreams(ctx, tx, owner)
		if err != nil {
			return err
		}
		if change.ExpectedRevision != list.Revision {
			return ErrConflict
		}
		switch {
		case change.SaveRuleSet != nil:
			err = saveApprovalRuleSet(ctx, tx, owner, list.RuleSets, *change.SaveRuleSet)
		case change.DeleteRuleSetID != nil:
			for _, upstream := range list.Items {
				if upstream.RuleSetID != nil && *upstream.RuleSetID == *change.DeleteRuleSetID {
					return ErrConflict
				}
			}
			err = tx.QueryRowContext(ctx, `DELETE FROM approval_rule_set WHERE owner_user_id = $1 AND id = $2 RETURNING id`,
				owner, *change.DeleteRuleSetID).Scan(new(string))
		case change.DeleteID != nil:
			err = tx.QueryRowContext(ctx, `DELETE FROM approval_upstream WHERE owner_user_id = $1 AND id = $2 RETURNING id`,
				owner, *change.DeleteID).Scan(new(string))
		case change.ActiveID != nil:
			err = selectApprovalUpstream(ctx, tx, owner, *change.ActiveID)
		case change.Save != nil:
			err = s.saveApprovalUpstream(ctx, tx, owner, list, *change.Save)
		default:
			return ErrInvalid
		}
		if err != nil {
			return onNoRows(err, ErrNotFound)
		}
		// Return this commit's revision so the editor cannot adopt a concurrent change as its baseline.
		saved, err = approvalUpstreams(ctx, tx, owner)
		return err
	})
	if err != nil {
		return ApprovalUpstreamList{}, err
	}
	return saved, nil
}

func saveApprovalRuleSet(ctx context.Context, tx *sql.Tx, owner string, rules []ApprovalRuleSet, rule ApprovalRuleSet) error {
	if err := rule.normalize(); err != nil {
		return err
	}
	var prev ApprovalRuleSet
	var duplicate bool
	for _, r := range rules {
		if r.ID == rule.ID {
			prev = r
		} else if r.Name == rule.Name {
			duplicate = true
		}
	}
	if rule.ID != "" && prev.ID == "" {
		return ErrNotFound
	}
	if duplicate {
		return ErrConflict
	}
	if rule.ID == "" {
		if len(rules) >= maxApprovalRuleSets {
			return ErrInvalid
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO approval_rule_set (owner_user_id,id,name,instructions,revision)
			VALUES ($1,$2,$3,$4,$5)`, owner, rand.Text(), rule.Name, rule.Instructions, rand.Text())
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE approval_rule_set SET name=$3, instructions=$4, revision=$5
		WHERE owner_user_id=$1 AND id=$2`, owner, rule.ID, rule.Name, rule.Instructions, rand.Text()); err != nil {
		return err
	}
	if prev.Instructions == rule.Instructions {
		return nil
	}
	// Only this owner's current selection can have a live approval in flight.
	_, err := tx.ExecContext(ctx, `UPDATE approval_upstream SET revision=$3
		WHERE owner_user_id=$1 AND rule_set_id=$2 AND active`, owner, rule.ID, rand.Text())
	return err
}

func (s *Store) saveApprovalUpstream(ctx context.Context, tx *sql.Tx, owner string, list ApprovalUpstreamList, input ApprovalUpstreamChange) error {
	draft, err := s.prepareApprovalUpstream(ctx, tx, owner, list, input)
	if err != nil {
		return err
	}
	v := draft.info
	if v.ID == "" {
		v.ID = rand.Text()
	}
	encrypted := draft.retainedKey
	if key := input.APIKey; key != nil && *key != "" {
		ring := s.secretRing.Load()
		if ring == nil {
			return ErrConfigEncryptionKeyRequired
		}
		encrypted, err = ring.Seal(approvalKeyDomain, approvalKeyIdentity(v.ID), approvalKeyField, []byte(*key))
		if err != nil {
			return configEncryptionError(err)
		}
	}
	if v.Active && !draft.wasActive {
		if err := selectApprovalUpstream(ctx, tx, owner, ""); err != nil {
			return err
		}
	}
	if input.ID == "" {
		_, err = tx.ExecContext(ctx, `INSERT INTO approval_upstream
			(id, owner_user_id, name, protocol, base_url, model, timeout_seconds, api_key_enc, active, revision, rule_set_id)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
			v.ID, owner, v.Name, v.Protocol, v.BaseURL, v.Model, v.TimeoutSeconds, encrypted, v.Active, rand.Text(), v.RuleSetID)
	} else {
		_, err = tx.ExecContext(ctx, `UPDATE approval_upstream SET name=$3, protocol=$4, base_url=$5, model=$6,
			timeout_seconds=$7, api_key_enc=$8, active=$9, revision=$10, rule_set_id=$11 WHERE id=$1 AND owner_user_id=$2`,
			v.ID, owner, v.Name, v.Protocol, v.BaseURL, v.Model, v.TimeoutSeconds, encrypted, v.Active, rand.Text(), v.RuleSetID)
	}
	return err
}

// Clear the old selection first to satisfy the partial unique index. Both rows
// get a fresh revision even if a user later switches back to the original.
func selectApprovalUpstream(ctx context.Context, tx *sql.Tx, owner, id string) error {
	_, err := tx.ExecContext(ctx, `UPDATE approval_upstream SET active=false, revision=$3
		WHERE owner_user_id=$1 AND active AND id<>$2`, owner, id, rand.Text())
	if err != nil || id == "" {
		return err
	}
	n, err := rowsAffected(tx.ExecContext(ctx, `UPDATE approval_upstream SET active=true, revision=$3
		WHERE owner_user_id=$1 AND id=$2`, owner, id, rand.Text()))
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}
