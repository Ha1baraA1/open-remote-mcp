package console

import (
	"errors"
	"net/http"
	"reflect"
	"strings"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
)

// Device owners see only the inherited protection categories and rule count.
type baselineSummary struct {
	Enabled    bool `json:"enabled"`
	Phones     bool `json:"phones"`
	PublicIPs  bool `json:"publicIPs"`
	PrivateIPs bool `json:"privateIPs"`
	RuleCount  int  `json:"ruleCount"`
}

func (s *Server) writeDeviceRedaction(w http.ResponseWriter, view store.DeviceOutputRedactionView) {
	var summary baselineSummary
	if b := view.BaselineSettings; b.Enabled {
		summary = baselineSummary{true, b.Phones, b.PublicIPs, b.PrivateIPs, len(b.Rules)}
	}
	writeJSON(w, http.StatusOK, struct {
		Settings config.OutputRedactionConfig `json:"outputRedaction"`
		Baseline baselineSummary              `json:"baseline"`
		Revision string                       `json:"revision"`
	}{view.Settings, summary, view.Revision})
}

func (s *Server) deviceOutputRedaction(w http.ResponseWriter, r *http.Request) {
	owner := r.Context().Value(requestKey{}).(requestInfo).userID
	view, err := s.db.DeviceOutputRedactionSnapshot(r.Context(), r.PathValue("id"), owner)
	if deviceLookupOK(w, r, err) {
		s.writeDeviceRedaction(w, view)
	}
}

func (s *Server) outputRedactionFieldProblems(err error) []FieldProblem {
	var redactionErr config.OutputRedactionError
	if errors.As(err, &redactionErr) && len(redactionErr.Errors) > 0 {
		return s.fieldProblems(redactionErr.Errors)
	}
	return nil
}

func (s *Server) auditOutputRedactionError(w http.ResponseWriter, r *http.Request, action string, err error, attrs ...any) {
	s.audit(r, action, "error", append(attrs, "error_code", "output_redaction_invalid")...)
	writeProblem(w, r, Problem{
		Status: http.StatusBadRequest,
		Code:   "output_redaction_invalid",
		Errors: s.outputRedactionFieldProblems(err),
	})
}

type deviceOutputRedactionInput struct {
	Settings         config.OutputRedactionConfig `json:"outputRedaction"`
	ExpectedRevision string                       `json:"expectedRevision"`
}

var deviceOutputRedactionUpdateRules = func() strictjson.FieldRules {
	rules := config.OutputRedactionFields()
	rules[reflect.TypeFor[deviceOutputRedactionInput]()] = map[string]strictjson.FieldRule{
		"outputRedaction":  strictjson.Required,
		"expectedRevision": strictjson.Required,
	}
	return rules
}()

func (s *Server) updateDeviceOutputRedaction(w http.ResponseWriter, r *http.Request) {
	const action = "device.output_redaction"
	var in deviceOutputRedactionInput
	if !readJSONWithOptions(w, r, &in, strictjson.Options{FieldRules: deviceOutputRedactionUpdateRules}) {
		return
	}
	if strings.TrimSpace(in.ExpectedRevision) == "" || len(in.ExpectedRevision) > 256 {
		writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
		return
	}
	ref, actor := deviceRef(r), s.actor(r)
	attrs := []any{"owner_user_id", actor.UserID, "device_id", ref.ID}
	view, err := s.db.SetDeviceOutputRedactionForActor(r.Context(), ref, in.ExpectedRevision, in.Settings, actor)
	if errors.Is(err, config.ErrOutputRedaction) {
		s.auditOutputRedactionError(w, r, action, err, attrs...)
		return
	}
	if errors.Is(err, store.ErrConflict) {
		s.auditError(w, r, action, "denied", http.StatusConflict, "output_redaction_conflict", attrs...)
		return
	}
	if s.deviceMutationOK(w, r, action, err, append(attrs, "enabled", in.Settings.Enabled, "rule_count", len(in.Settings.Rules))...) {
		s.events.ResyncUser(actor.UserID)
		s.writeDeviceRedaction(w, view)
	}
}

type outputRedactionPreviewInput struct {
	Settings config.OutputRedactionConfig `json:"outputRedaction"`
	Sample   string                       `json:"sample"`
}

var outputRedactionPreviewRules = func() strictjson.FieldRules {
	rules := config.OutputRedactionFields()
	rules[reflect.TypeFor[outputRedactionPreviewInput]()] = map[string]strictjson.FieldRule{
		"outputRedaction": strictjson.Required,
		"sample":          strictjson.Required,
	}
	return rules
}()

func (s *Server) readOutputRedactionPreview(w http.ResponseWriter, r *http.Request) (*config.OutputRedactor, string, bool) {
	var in outputRedactionPreviewInput
	if !readJSONWithOptions(w, r, &in, strictjson.Options{FieldRules: outputRedactionPreviewRules}) {
		return nil, "", false
	}
	if in.Sample == "" || len(in.Sample) > 8192 {
		writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
		return nil, "", false
	}
	matcher, err := config.NewOutputRedactor(in.Settings)
	if err != nil {
		writeProblem(w, r, Problem{
			Status: http.StatusBadRequest,
			Code:   "output_redaction_invalid",
			Errors: s.outputRedactionFieldProblems(err),
		})
		return nil, "", false
	}
	return matcher, in.Sample, true
}

func (s *Server) previewDeviceOutputRedaction(w http.ResponseWriter, r *http.Request) {
	owner := r.Context().Value(requestKey{}).(requestInfo).userID
	view, err := s.db.DeviceOutputRedactionSnapshot(r.Context(), r.PathValue("id"), owner)
	if !deviceLookupOK(w, r, err) {
		return
	}
	matcher, sample, ok := s.readOutputRedactionPreview(w, r)
	if !ok {
		return
	}
	baselinePreview := sample
	if view.BaselineRedactor != nil {
		baselinePreview = view.BaselineRedactor.Scrub(sample)
	}
	combined := view.BaselineRedactor.WithDeviceRules(matcher)
	writeJSON(w, http.StatusOK, struct {
		BaselinePreview string `json:"baselinePreview"`
		Preview         string `json:"preview"`
		Revision        string `json:"revision"`
	}{
		BaselinePreview: baselinePreview,
		Preview:         combined.Scrub(sample),
		Revision:        view.Revision,
	})
}

// Preview the draft as enabled, using the same composition as MCP. Neither
// the draft rules nor the sample are stored or included in audit logs.
func (s *Server) previewOutputRedaction(w http.ResponseWriter, r *http.Request) {
	matcher, sample, ok := s.readOutputRedactionPreview(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Preview string `json:"preview"`
	}{
		Preview: matcher.Scrub(sample),
	})
}
