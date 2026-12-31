package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"maps"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
)

const (
	MaxUserInstructionsBytes  = limits.MaxGlobalInstructionsBytes
	MaxDeviceContextBytes     = limits.MaxDeviceContextBytes
	MaxDeviceDescriptionBytes = limits.MaxDeviceDescriptionBytes
	MaxDeviceReviewRuleRunes  = limits.MaxDeviceReviewRuleRunes
)

var (
	ErrContextInvalid           = errors.New("context text is invalid")
	ErrDeviceDescriptionInvalid = errors.New("device description is invalid")
	ErrDeviceReviewRulesInvalid = errors.New("device review rules are invalid")
)

// Callers normalize and validate the text once at the API boundary before persisting it.
func NormalizeUserInstructions(raw string) (string, error) {
	return normalizeContextText(raw, MaxUserInstructionsBytes)
}

func NormalizeDeviceContext(raw string) (string, error) {
	return normalizeContextText(raw, MaxDeviceContextBytes)
}

func NormalizeDeviceDescription(raw string) (string, error) {
	text := strings.TrimSpace(raw)
	if !utf8.ValidString(text) || len(text) > MaxDeviceDescriptionBytes || strings.IndexFunc(text, func(r rune) bool {
		return unicode.IsControl(r) || r == '\u2028' || r == '\u2029'
	}) >= 0 {
		return "", ErrDeviceDescriptionInvalid
	}
	return text, nil
}

func NormalizeDeviceReviewRules(raw string) (string, error) {
	text := normalizeLineEndings(raw)
	text = strings.TrimSpace(text)
	if text == "" {
		return "", nil
	}
	if !utf8.ValidString(text) || utf8.RuneCountInString(text) > MaxDeviceReviewRuleRunes || strings.IndexFunc(text, func(r rune) bool {
		return unicode.IsControl(r) && r != '\n' && r != '\t'
	}) >= 0 {
		return "", ErrDeviceReviewRulesInvalid
	}
	return text, nil
}

func normalizeContextText(raw string, limit int) (string, error) {
	text := normalizeLineEndings(raw)
	if strings.TrimSpace(text) == "" {
		return "", nil
	}
	text = strings.TrimRightFunc(text, unicode.IsSpace)
	if !utf8.ValidString(text) || strings.IndexByte(text, 0) >= 0 || len(text) > limit {
		return "", ErrContextInvalid
	}
	return text, nil
}

func normalizeLineEndings(raw string) string {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	return strings.ReplaceAll(raw, "\r", "\n")
}

// ContextEntry is one immutable snapshot value returned by the Context readers.
type ContextEntry struct {
	Text      string
	UpdatedAt *time.Time
}

// DeviceReviewRuleSettings is one device's private auto-review restriction state.
type DeviceReviewRuleSettings struct {
	Instructions string
	Revision     string
	UpdatedAt    *time.Time
}

func emptyDeviceReviewRevision(generation string) string {
	return "empty:" + generation
}

// The Hub has a single writer lease. Publish immutable snapshots after commit
// for MCP context reads and Console UI display. Live auto-review reads use
// ApprovalUpstreamForDevice to snapshot rules and revision atomically in PostgreSQL.
type contextSnapshot struct {
	users       map[string]userContextEntry
	devices     map[string]deviceContextEntry
	reviewRules map[string]deviceReviewRuleEntry
}

type userContextEntry struct {
	instructions string
	updatedAt    time.Time
}

type deviceContextEntry struct {
	owner, generation, context string
	updatedAt                  time.Time
}

type deviceReviewRuleEntry struct {
	owner, generation, revision, instructions string
	updatedAt                                 time.Time
}

func (s *Store) loadContexts(ctx context.Context) error {
	state := &contextSnapshot{
		users:       make(map[string]userContextEntry),
		devices:     make(map[string]deviceContextEntry),
		reviewRules: make(map[string]deviceReviewRuleEntry),
	}
	users, err := s.db.QueryContext(ctx, `SELECT user_id, instructions, updated_at FROM user_contexts`)
	if err != nil {
		return err
	}
	for users.Next() {
		var id, instructions string
		var updatedAt int64
		if err := users.Scan(&id, &instructions, &updatedAt); err != nil {
			_ = users.Close()
			return err
		}
		state.users[id] = userContextEntry{instructions: instructions, updatedAt: time.Unix(0, updatedAt).UTC()}
	}
	if err := errors.Join(users.Err(), users.Close()); err != nil {
		return err
	}
	devices, err := s.db.QueryContext(ctx, `SELECT c.device_id, c.owner_user_id, c.generation, c.context, c.updated_at
		FROM device_contexts c WHERE EXISTS (
			SELECT 1 FROM devices d WHERE d.id = c.device_id AND d.owner_user_id = c.owner_user_id AND d.generation = c.generation)`)
	if err != nil {
		return err
	}
	for devices.Next() {
		var id string
		var entry deviceContextEntry
		var updatedAt int64
		if err := devices.Scan(&id, &entry.owner, &entry.generation, &entry.context, &updatedAt); err != nil {
			_ = devices.Close()
			return err
		}
		entry.updatedAt = time.Unix(0, updatedAt).UTC()
		state.devices[id] = entry
	}
	if err := errors.Join(devices.Err(), devices.Close()); err != nil {
		return err
	}
	rules, err := s.db.QueryContext(ctx, `SELECT r.device_id, r.owner_user_id, r.generation, r.revision, r.instructions, r.updated_at
		FROM device_review_rules r WHERE EXISTS (
			SELECT 1 FROM devices d WHERE d.id = r.device_id AND d.owner_user_id = r.owner_user_id AND d.generation = r.generation)`)
	if err != nil {
		return err
	}
	for rules.Next() {
		var id string
		var entry deviceReviewRuleEntry
		var updatedAt int64
		if err := rules.Scan(&id, &entry.owner, &entry.generation, &entry.revision, &entry.instructions, &updatedAt); err != nil {
			_ = rules.Close()
			return err
		}
		entry.updatedAt = time.Unix(0, updatedAt).UTC()
		state.reviewRules[id] = entry
	}
	if err := errors.Join(rules.Err(), rules.Close()); err != nil {
		return err
	}
	s.contexts.Store(state)
	return nil
}

func (s *Store) UserContext(owner string) ContextEntry {
	state := s.contexts.Load()
	if state == nil {
		return ContextEntry{}
	}
	entry, ok := state.users[owner]
	if !ok || entry.instructions == "" {
		return ContextEntry{}
	}
	updatedAt := entry.updatedAt
	return ContextEntry{Text: entry.instructions, UpdatedAt: &updatedAt}
}

func (s *Store) deviceContextEntry(owner, id string) (deviceContextEntry, bool) {
	state := s.contexts.Load()
	if state == nil {
		return deviceContextEntry{}, false
	}
	entry, ok := state.devices[id]
	if !ok || entry.owner != owner {
		return deviceContextEntry{}, false
	}
	return entry, true
}

func (s *Store) DeviceContext(owner, id string) ContextEntry {
	entry, ok := s.deviceContextEntry(owner, id)
	if !ok || entry.context == "" {
		return ContextEntry{}
	}
	updatedAt := entry.updatedAt
	return ContextEntry{Text: entry.context, UpdatedAt: &updatedAt}
}

func (s *Store) HasDeviceContext(owner, id string) bool {
	entry, ok := s.deviceContextEntry(owner, id)
	return ok && entry.context != ""
}

// DeviceContextSettings validates active ownership before returning the stored context.
func (s *Store) DeviceContextSettings(ctx context.Context, id, owner string) (ContextEntry, error) {
	row, err := s.DeviceOwned(ctx, id, owner)
	if err != nil {
		return ContextEntry{}, err
	}
	entry, ok := s.deviceContextEntry(owner, id)
	if !ok || entry.generation != row.Generation {
		return ContextEntry{}, nil
	}
	updatedAt := entry.updatedAt
	return ContextEntry{Text: entry.context, UpdatedAt: &updatedAt}, nil
}

// Callers normalize and validate the instructions with NormalizeUserInstructions first.
func (s *Store) SetUserInstructionsForActor(ctx context.Context, instructions string, actor Actor) (ContextEntry, error) {
	s.contextMu.Lock()
	defer s.contextMu.Unlock()
	var updatedAt time.Time
	err := s.updateAs(ctx, authzShared, &actor, func(tx *sql.Tx, now time.Time) error {
		updatedAt = now
		if instructions == "" {
			_, err := tx.ExecContext(ctx, `DELETE FROM user_contexts WHERE user_id = $1`, actor.UserID)
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO user_contexts (user_id, instructions, updated_at) VALUES ($1, $2, $3)
			ON CONFLICT (user_id) DO UPDATE SET instructions = excluded.instructions, updated_at = excluded.updated_at`,
			actor.UserID, instructions, now.UnixNano())
		return err
	})
	if err != nil {
		return ContextEntry{}, err
	}
	state := s.contexts.Load()
	next := *state
	next.users = maps.Clone(state.users)
	if instructions == "" {
		delete(next.users, actor.UserID)
	} else {
		next.users[actor.UserID] = userContextEntry{instructions: instructions, updatedAt: updatedAt}
	}
	s.contexts.Store(&next)
	if instructions == "" {
		return ContextEntry{}, nil
	}
	updated := updatedAt
	return ContextEntry{Text: instructions, UpdatedAt: &updated}, nil
}

// Callers normalize and validate the text with NormalizeDeviceContext first.
func (s *Store) SetDeviceContextForActor(ctx context.Context, ref DeviceRef, text string, actor Actor) (ContextEntry, error) {
	if !ValidDeviceID(ref.ID) {
		return ContextEntry{}, ErrInvalid
	}
	s.contextMu.Lock()
	defer s.contextMu.Unlock()
	var updatedAt time.Time
	err := s.updateAs(ctx, authzShared, &actor, func(tx *sql.Tx, now time.Time) error {
		if err := s.lockDevice(ctx, tx, ref, actor.UserID, ""); err != nil {
			return err
		}
		updatedAt = now
		if text == "" {
			_, err := tx.ExecContext(ctx, `DELETE FROM device_contexts WHERE device_id = $1`, ref.ID)
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO device_contexts (device_id, owner_user_id, generation, context, updated_at)
			VALUES ($1, $2, $3, $4, $5) ON CONFLICT (device_id) DO UPDATE SET owner_user_id = excluded.owner_user_id,
			generation = excluded.generation, context = excluded.context, updated_at = excluded.updated_at`,
			ref.ID, actor.UserID, ref.Generation, text, now.UnixNano())
		return err
	})
	if err != nil {
		return ContextEntry{}, err
	}
	s.publishDeviceContextLocked(ref.ID, text, actor.UserID, ref.Generation, updatedAt)
	if text == "" {
		return ContextEntry{}, nil
	}
	updated := updatedAt
	return ContextEntry{Text: text, UpdatedAt: &updated}, nil
}

// Caller holds contextMu.
func (s *Store) publishDeviceContextLocked(id, text, owner, generation string, updatedAt time.Time) {
	state := s.contexts.Load()
	next := *state
	next.devices = maps.Clone(state.devices)
	if text == "" {
		if _, exists := next.devices[id]; !exists {
			return
		}
		delete(next.devices, id)
	} else {
		next.devices[id] = deviceContextEntry{owner: owner, generation: generation, context: text, updatedAt: updatedAt}
	}
	s.contexts.Store(&next)
}

func (s *Store) deviceReviewRuleEntry(owner, id string) (deviceReviewRuleEntry, bool) {
	state := s.contexts.Load()
	if state == nil {
		return deviceReviewRuleEntry{}, false
	}
	entry, ok := state.reviewRules[id]
	if !ok || entry.owner != owner {
		return deviceReviewRuleEntry{}, false
	}
	return entry, true
}

// DeviceReviewRules returns the cached device-specific auto-review rules for
// non-security-critical UI previews without DB I/O. Live auto-review uses
// ApprovalUpstreamForDevice to avoid revision/cache races.
func (s *Store) DeviceReviewRules(owner, id string) string {
	entry, ok := s.deviceReviewRuleEntry(owner, id)
	if !ok {
		return ""
	}
	return entry.instructions
}

// HasDeviceReviewRules reports whether the owned device currently has custom auto-review rules.
func (s *Store) HasDeviceReviewRules(owner, id string) bool {
	entry, ok := s.deviceReviewRuleEntry(owner, id)
	return ok && entry.instructions != ""
}

// DeviceReviewRulesSettings validates active ownership before returning the device's review rules and CAS revision.
func (s *Store) DeviceReviewRulesSettings(ctx context.Context, id, owner string) (DeviceReviewRuleSettings, error) {
	row, err := s.DeviceOwned(ctx, id, owner)
	if err != nil {
		return DeviceReviewRuleSettings{}, err
	}
	var instructions, revision string
	var updatedAt int64
	err = s.db.QueryRowContext(ctx, `SELECT instructions, revision, updated_at FROM device_review_rules
		WHERE device_id = $1 AND owner_user_id = $2 AND generation = $3`,
		row.ID, owner, row.Generation).Scan(&instructions, &revision, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return DeviceReviewRuleSettings{Revision: emptyDeviceReviewRevision(row.Generation)}, nil
	}
	if err != nil {
		return DeviceReviewRuleSettings{}, err
	}
	updated := time.Unix(0, updatedAt).UTC()
	return DeviceReviewRuleSettings{
		Instructions: instructions,
		Revision:     revision,
		UpdatedAt:    &updated,
	}, nil
}

// SetDeviceReviewRulesForActor updates or clears a device's private auto-review restrictions.
// Callers normalize and validate raw instructions with NormalizeDeviceReviewRules first.
// Any content change atomically rotates the owner's active approval_upstream.revision so
// in-flight model reviews fail their CAS fence and fall back to human review.
func (s *Store) SetDeviceReviewRulesForActor(ctx context.Context, ref DeviceRef, expectedRevision, instructions string, actor Actor) (DeviceReviewRuleSettings, error) {
	if !ValidDeviceID(ref.ID) {
		return DeviceReviewRuleSettings{}, ErrInvalid
	}
	if strings.TrimSpace(expectedRevision) == "" {
		return DeviceReviewRuleSettings{}, ErrConflict
	}
	actor.RequireReauth = true
	s.contextMu.Lock()
	defer s.contextMu.Unlock()

	var result DeviceReviewRuleSettings
	var updatedAt time.Time
	var changed bool
	err := s.updateAs(ctx, authzExclusive, &actor, func(tx *sql.Tx, now time.Time) error {
		if err := s.lockDevice(ctx, tx, ref, actor.UserID, ""); err != nil {
			return err
		}
		var prevInstructions, prevRevision string
		var prevUpdatedAt int64
		var exists bool
		err := tx.QueryRowContext(ctx, `SELECT instructions, revision, updated_at FROM device_review_rules
			WHERE device_id = $1 AND owner_user_id = $2 AND generation = $3 FOR UPDATE`,
			ref.ID, actor.UserID, ref.Generation).Scan(&prevInstructions, &prevRevision, &prevUpdatedAt)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			prevRevision = emptyDeviceReviewRevision(ref.Generation)
		case err != nil:
			return err
		default:
			exists = true
		}
		if prevRevision != expectedRevision {
			return ErrConflict
		}
		if prevInstructions == instructions && exists == (instructions != "") {
			result = DeviceReviewRuleSettings{Instructions: prevInstructions, Revision: prevRevision}
			if exists {
				prevTime := time.Unix(0, prevUpdatedAt).UTC()
				result.UpdatedAt = &prevTime
			}
			return nil
		}
		changed = true
		updatedAt = now
		if instructions == "" {
			if _, err := tx.ExecContext(ctx, `DELETE FROM device_review_rules WHERE device_id = $1`, ref.ID); err != nil {
				return err
			}
			result = DeviceReviewRuleSettings{Revision: emptyDeviceReviewRevision(ref.Generation)}
		} else {
			newRev := rand.Text()
			if _, err := tx.ExecContext(ctx, `INSERT INTO device_review_rules (device_id, owner_user_id, generation, revision, instructions, updated_at)
				VALUES ($1, $2, $3, $4, $5, $6)
				ON CONFLICT (device_id) DO UPDATE SET owner_user_id = excluded.owner_user_id,
					generation = excluded.generation, revision = excluded.revision,
					instructions = excluded.instructions, updated_at = excluded.updated_at`,
				ref.ID, actor.UserID, ref.Generation, newRev, instructions, now.UnixNano()); err != nil {
				return err
			}
			updated := now
			result = DeviceReviewRuleSettings{
				Instructions: instructions,
				Revision:     newRev,
				UpdatedAt:    &updated,
			}
		}
		// Fence in-flight auto reviews by bumping the active upstream revision in the same transaction.
		_, err = tx.ExecContext(ctx, `UPDATE approval_upstream SET revision = $2 WHERE owner_user_id = $1 AND active`,
			actor.UserID, rand.Text())
		return err
	})
	if err != nil {
		return DeviceReviewRuleSettings{}, err
	}
	if changed {
		s.publishDeviceReviewRulesLocked(ref.ID, instructions, actor.UserID, ref.Generation, result.Revision, updatedAt)
	}
	return result, nil
}

// Caller holds contextMu.
func (s *Store) publishDeviceReviewRulesLocked(id, instructions, owner, generation, revision string, updatedAt time.Time) {
	state := s.contexts.Load()
	next := *state
	next.reviewRules = maps.Clone(state.reviewRules)
	if instructions == "" {
		if _, exists := next.reviewRules[id]; !exists {
			return
		}
		delete(next.reviewRules, id)
	} else {
		next.reviewRules[id] = deviceReviewRuleEntry{
			owner: owner, generation: generation, revision: revision, instructions: instructions, updatedAt: updatedAt,
		}
	}
	s.contexts.Store(&next)
}
