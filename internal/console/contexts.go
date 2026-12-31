package console

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
)

type userContextDocument struct {
	Instructions     string     `json:"instructions"`
	MaxBytes         int        `json:"maxBytes"`
	RecommendedChars int        `json:"recommendedChars"`
	UpdatedAt        *time.Time `json:"updatedAt,omitempty"`
}

type deviceContextDocument struct {
	Context          string     `json:"context"`
	MaxBytes         int        `json:"maxBytes"`
	RecommendedBytes int        `json:"recommendedBytes"`
	UpdatedAt        *time.Time `json:"updatedAt,omitempty"`
}

type deviceReviewRulesDocument struct {
	DeviceID         string     `json:"deviceId"`
	Instructions     string     `json:"instructions"`
	Revision         string     `json:"revision"`
	MaxRunes         int        `json:"maxRunes"`
	RecommendedBytes int        `json:"recommendedBytes"`
	UpdatedAt        *time.Time `json:"updatedAt,omitempty"`
}

func decodeContextInput(w http.ResponseWriter, r *http.Request, dst any, field string) bool {
	return readJSONWithOptions(w, r, dst, strictjson.Options{
		MaxBytes: 64 << 10, RejectNullFields: []string{field},
	})
}

func (s *Server) contextData(w http.ResponseWriter, r *http.Request) {
	info := r.Context().Value(requestKey{}).(requestInfo)
	entry := s.db.UserContext(info.userID)
	writeJSON(w, http.StatusOK, userContextDocument{
		Instructions:     entry.Text,
		MaxBytes:         store.MaxUserInstructionsBytes,
		RecommendedChars: limits.RecommendedGlobalInstructionsChars,
		UpdatedAt:        entry.UpdatedAt,
	})
}

func (s *Server) updateContext(w http.ResponseWriter, r *http.Request) {
	const action = "account.context"
	var in struct {
		Instructions *string `json:"instructions"`
	}
	if !decodeContextInput(w, r, &in, "instructions") {
		return
	}
	if in.Instructions == nil {
		writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
		return
	}
	raw := *in.Instructions
	instructions, err := store.NormalizeUserInstructions(raw)
	if err != nil {
		s.auditError(w, r, action, "error", http.StatusBadRequest, "context_invalid",
			"bytes", len(raw), "empty", strings.TrimSpace(raw) == "")
		return
	}
	attrs := []any{"bytes", len(instructions), "empty", instructions == ""}
	actor := s.actor(r)
	entry, err := s.db.SetUserInstructionsForActor(r.Context(), instructions, actor)
	if !s.accountContextMutationOK(w, r, action, err, attrs...) {
		return
	}
	s.events.ResyncUser(actor.UserID)
	writeJSON(w, http.StatusOK, userContextDocument{
		Instructions:     instructions,
		MaxBytes:         store.MaxUserInstructionsBytes,
		RecommendedChars: limits.RecommendedGlobalInstructionsChars,
		UpdatedAt:        entry.UpdatedAt,
	})
}

func (s *Server) accountContextMutationOK(w http.ResponseWriter, r *http.Request, action string, err error, attrs ...any) bool {
	if err == nil {
		s.audit(r, action, "ok", attrs...)
		return true
	}
	if s.writeActorError(w, r, err) {
		s.audit(r, action, "denied", attrs...)
		return false
	}
	status, code := http.StatusBadRequest, codeInvalidRequest
	if !errors.Is(err, store.ErrInvalid) {
		status, code = http.StatusServiceUnavailable, codeActionUnconfirmed
	}
	s.auditError(w, r, action, "error", status, code, attrs...)
	return false
}

func (s *Server) deviceContextData(w http.ResponseWriter, r *http.Request, id string) {
	info := r.Context().Value(requestKey{}).(requestInfo)
	entry, err := s.db.DeviceContextSettings(r.Context(), id, info.userID)
	if deviceLookupOK(w, r, err) {
		writeJSON(w, http.StatusOK, deviceContextDocument{
			Context:          entry.Text,
			MaxBytes:         store.MaxDeviceContextBytes,
			RecommendedBytes: limits.RecommendedDeviceContextBytes,
			UpdatedAt:        entry.UpdatedAt,
		})
	}
}

func (s *Server) updateDeviceContext(w http.ResponseWriter, r *http.Request, id string) {
	const action = "device.context"
	var in struct {
		Context *string `json:"context"`
	}
	if !decodeContextInput(w, r, &in, "context") {
		return
	}
	if in.Context == nil {
		writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
		return
	}
	actor := s.actor(r)
	raw := *in.Context
	text, err := store.NormalizeDeviceContext(raw)
	if err != nil {
		s.auditError(w, r, action, "error", http.StatusBadRequest, "context_invalid",
			"owner_user_id", actor.UserID, "device_id", id, "bytes", len(raw), "empty", strings.TrimSpace(raw) == "")
		return
	}
	attrs := []any{"owner_user_id", actor.UserID, "device_id", id, "bytes", len(text), "empty", text == ""}
	entry, err := s.db.SetDeviceContextForActor(r.Context(), deviceRef(r), text, actor)
	if s.deviceMutationOK(w, r, action, err, attrs...) {
		s.events.DeviceUpdated(actor.UserID, id)
		writeJSON(w, http.StatusOK, deviceContextDocument{
			Context:          text,
			MaxBytes:         store.MaxDeviceContextBytes,
			RecommendedBytes: limits.RecommendedDeviceContextBytes,
			UpdatedAt:        entry.UpdatedAt,
		})
	}
}

func (s *Server) deviceReviewRulesData(w http.ResponseWriter, r *http.Request, id string) {
	info := r.Context().Value(requestKey{}).(requestInfo)
	settings, err := s.db.DeviceReviewRulesSettings(r.Context(), id, info.userID)
	if deviceLookupOK(w, r, err) {
		writeJSON(w, http.StatusOK, deviceReviewRulesDocument{
			DeviceID:         id,
			Instructions:     settings.Instructions,
			Revision:         settings.Revision,
			MaxRunes:         store.MaxDeviceReviewRuleRunes,
			RecommendedBytes: limits.RecommendedDeviceReviewRuleBytes,
			UpdatedAt:        settings.UpdatedAt,
		})
	}
}

func (s *Server) updateDeviceReviewRules(w http.ResponseWriter, r *http.Request, id string) {
	const action = "device.review_rules"
	var in struct {
		Instructions     *string `json:"instructions"`
		ExpectedRevision *string `json:"expectedRevision"`
	}
	if !readJSONWithOptions(w, r, &in, strictjson.Options{
		MaxBytes:         64 << 10,
		RejectNullFields: []string{"instructions", "expectedRevision"},
	}) {
		return
	}
	if in.Instructions == nil || in.ExpectedRevision == nil {
		writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
		return
	}
	actor := s.actor(r)
	raw := *in.Instructions
	instructions, err := store.NormalizeDeviceReviewRules(raw)
	if err != nil {
		s.auditError(w, r, action, "error", http.StatusBadRequest, "device_review_rules_invalid",
			"owner_user_id", actor.UserID, "device_id", id, "bytes", len(raw), "empty", strings.TrimSpace(raw) == "")
		return
	}
	if instructions != "" && s.reviewRedactor.SensitiveText(instructions) {
		s.auditError(w, r, action, "error", http.StatusBadRequest, "sensitive_instructions",
			"owner_user_id", actor.UserID, "device_id", id, "bytes", len(instructions))
		return
	}
	attrs := []any{"owner_user_id", actor.UserID, "device_id", id, "bytes", len(instructions), "empty", instructions == ""}
	saved, err := s.db.SetDeviceReviewRulesForActor(r.Context(), deviceRef(r), *in.ExpectedRevision, instructions, actor)
	if s.deviceMutationOK(w, r, action, err, attrs...) {
		s.events.DeviceUpdated(actor.UserID, id)
		writeJSON(w, http.StatusOK, deviceReviewRulesDocument{
			DeviceID:         id,
			Instructions:     saved.Instructions,
			Revision:         saved.Revision,
			MaxRunes:         store.MaxDeviceReviewRuleRunes,
			RecommendedBytes: limits.RecommendedDeviceReviewRuleBytes,
			UpdatedAt:        saved.UpdatedAt,
		})
	}
}
