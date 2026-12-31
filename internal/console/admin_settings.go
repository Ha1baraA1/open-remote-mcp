package console

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"strings"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
)

type adminSettings struct {
	AllowSelfRegistration      bool                         `json:"allowSelfRegistration"`
	AgentReleaseURL            string                       `json:"agentReleaseUrl"`
	AgentReleaseConfigured     bool                         `json:"agentReleaseConfigured"`
	SelfRegistrationAvailable  bool                         `json:"selfRegistrationAvailable"`
	OutputRedaction            config.OutputRedactionConfig `json:"outputRedaction"`
	OutputRedactionRevision    string                       `json:"outputRedactionRevision"`
	ApprovalDefaults           store.ApprovalDefaults       `json:"approvalDefaults"`
	ApprovalDefaultsRevision   string                       `json:"approvalDefaultsRevision"`
	ExecutionRetention         store.ExecutionRetention     `json:"executionRetention"`
	ExecutionRetentionRevision string                       `json:"executionRetentionRevision"`
}

func (s *Server) loadAdminSettings(ctx context.Context) (adminSettings, error) {
	registration, err := s.db.SelfRegistrationEnabled(ctx)
	if err != nil {
		return adminSettings{}, err
	}
	url, err := s.db.AgentReleaseURL(ctx)
	if err != nil {
		return adminSettings{}, err
	}
	defaults, defaultsRevision, err := s.db.ApprovalDefaults(ctx)
	if err != nil {
		return adminSettings{}, err
	}
	retention, retentionRevision, err := s.db.ExecutionRetention(ctx)
	if err != nil {
		return adminSettings{}, err
	}
	outputRedaction, outputRedactionRev := s.db.GlobalOutputRedactionSnapshot()
	return adminSettings{
		AllowSelfRegistration:      registration,
		AgentReleaseURL:            url,
		AgentReleaseConfigured:     s.cfg.AgentReleases != nil,
		SelfRegistrationAvailable:  s.authMode != config.ConsoleAuthModeProxyHeader,
		OutputRedaction:            outputRedaction,
		OutputRedactionRevision:    outputRedactionRev,
		ApprovalDefaults:           defaults,
		ApprovalDefaultsRevision:   defaultsRevision,
		ExecutionRetention:         retention,
		ExecutionRetentionRevision: retentionRevision,
	}, nil
}

func (s *Server) adminSettingsData(w http.ResponseWriter, r *http.Request) {
	settings, err := s.loadAdminSettings(r.Context())
	if err != nil {
		writeError(w, r, http.StatusServiceUnavailable, codeActionUnconfirmed)
		return
	}
	writeJSON(w, http.StatusOK, settings)
}

type adminSettingsInput struct {
	AllowSelfRegistration *bool                         `json:"allowSelfRegistration"`
	AgentReleaseURL       *string                       `json:"agentReleaseUrl"`
	OutputRedaction       *config.OutputRedactionConfig `json:"outputRedaction"`
	ApprovalDefaults      *store.ApprovalDefaults       `json:"approvalDefaults"`
	ExecutionRetention    *store.ExecutionRetention     `json:"executionRetention"`
	ExpectedRevision      *string                       `json:"expectedRevision"`
}

var adminSettingsUpdateRules = func() strictjson.FieldRules {
	rules := config.OutputRedactionFields()
	rules[reflect.TypeFor[adminSettingsInput]()] = map[string]strictjson.FieldRule{
		"allowSelfRegistration": strictjson.OptionalNonNull,
		"agentReleaseUrl":       strictjson.OptionalNonNull,
		"outputRedaction":       strictjson.OptionalNonNull,
		"approvalDefaults":      strictjson.OptionalNonNull,
		"executionRetention":    strictjson.OptionalNonNull,
		"expectedRevision":      strictjson.OptionalNonNull,
	}
	rules[reflect.TypeFor[store.ApprovalDefaults]()] = map[string]strictjson.FieldRule{
		"syncHumanTimeoutSeconds": strictjson.Required, "asyncHumanTimeoutSeconds": strictjson.Required,
	}
	rules[reflect.TypeFor[store.ExecutionRetention]()] = map[string]strictjson.FieldRule{
		"retentionDays": strictjson.Required, "maxRetainedJobs": strictjson.Required,
	}
	return rules
}()

func (s *Server) updateAdminSettings(w http.ResponseWriter, r *http.Request) {
	var in adminSettingsInput
	if !readJSONWithOptions(w, r, &in, strictjson.Options{
		FieldRules: adminSettingsUpdateRules, RequireExactFieldNames: true,
	}) {
		return
	}
	changes := 0
	for _, present := range []bool{
		in.AllowSelfRegistration != nil,
		in.AgentReleaseURL != nil,
		in.OutputRedaction != nil,
		in.ApprovalDefaults != nil,
		in.ExecutionRetention != nil,
	} {
		if present {
			changes++
		}
	}
	if changes != 1 {
		writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
		return
	}
	if in.OutputRedaction != nil || in.ApprovalDefaults != nil || in.ExecutionRetention != nil {
		if in.ExpectedRevision == nil || strings.TrimSpace(*in.ExpectedRevision) == "" || len(*in.ExpectedRevision) > 256 {
			writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
			return
		}
	} else if in.ExpectedRevision != nil {
		writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
		return
	}

	if in.ApprovalDefaults != nil {
		const action = "settings.approval_defaults"
		if err := s.db.SetApprovalDefaultsForActor(r.Context(), *in.ExpectedRevision, *in.ApprovalDefaults, s.actor(r)); err != nil {
			s.writeAccountError(w, r, action, err)
			return
		}
		s.audit(r, action, "ok")
		s.events.ResyncAll()
		s.adminSettingsData(w, r)
		return
	}
	if in.ExecutionRetention != nil {
		const action = "settings.execution_retention"
		if err := s.db.SetExecutionRetentionForActor(r.Context(), *in.ExpectedRevision, *in.ExecutionRetention, s.actor(r)); err != nil {
			s.writeAccountError(w, r, action, err)
			return
		}
		_, _ = s.db.CleanupJobs(r.Context(), in.ExecutionRetention.MaxRetainedJobs)
		_ = s.db.Cleanup(r.Context())
		s.audit(r, action, "ok", "retention_days", in.ExecutionRetention.RetentionDays, "max_retained_jobs", in.ExecutionRetention.MaxRetainedJobs)
		s.events.ResyncAll()
		s.adminSettingsData(w, r)
		return
	}
	settings, err := s.loadAdminSettings(r.Context())
	if err != nil {
		writeError(w, r, http.StatusServiceUnavailable, codeActionUnconfirmed)
		return
	}
	if in.OutputRedaction != nil {
		const action = "settings.output_redaction"
		nextRev, err := s.db.SetOutputRedactionForActor(r.Context(), *in.ExpectedRevision, *in.OutputRedaction, s.actor(r))
		if errors.Is(err, config.ErrOutputRedaction) {
			s.auditOutputRedactionError(w, r, action, err)
			return
		}
		if errors.Is(err, store.ErrConflict) {
			s.auditError(w, r, action, "denied", http.StatusConflict, "output_redaction_conflict")
			return
		}
		if err != nil {
			s.writeAccountError(w, r, action, err)
			return
		}
		settings.OutputRedaction = *in.OutputRedaction
		settings.OutputRedactionRevision = nextRev
		s.events.ResyncAll()
		s.audit(r, action, "ok", "enabled", in.OutputRedaction.Enabled, "rule_count", len(in.OutputRedaction.Rules))
		writeJSON(w, http.StatusOK, settings)
		return
	}
	if in.AllowSelfRegistration != nil {
		if !settings.SelfRegistrationAvailable {
			writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
			return
		}
		if err := s.db.SetSelfRegistrationEnabledForActor(r.Context(), *in.AllowSelfRegistration, s.actor(r)); err != nil {
			s.writeAccountError(w, r, "settings.registration", err)
			return
		}
		settings.AllowSelfRegistration = *in.AllowSelfRegistration
		s.audit(r, "settings.registration", "ok")
		writeJSON(w, http.StatusOK, settings)
		return
	}
	if !settings.AgentReleaseConfigured {
		s.auditError(w, r, "settings.agent_release_source", "error", http.StatusServiceUnavailable, "agent_updates_unconfigured")
		return
	}
	value := *in.AgentReleaseURL
	source, err := s.cfg.AgentReleases.WithURL(value)
	if err != nil {
		s.auditError(w, r, "settings.agent_release_source", "error", http.StatusBadRequest, "agent_release_source_invalid")
		return
	}
	if value != "" {
		value = source.URL()
	}
	if err := s.db.SetAgentReleaseURLForActor(r.Context(), value, s.actor(r)); err != nil {
		s.writeAccountError(w, r, "settings.agent_release_source", err)
		return
	}
	settings.AgentReleaseURL = value
	s.events.ResyncAll()
	s.audit(r, "settings.agent_release_source", "ok")
	writeJSON(w, http.StatusOK, settings)
}
