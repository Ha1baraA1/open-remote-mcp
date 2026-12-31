package console

import (
	"context"
	"errors"
	"net/http"

	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	tunnelhub "github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/hub"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

type RuntimeService interface {
	AgentRuntimeOwned(context.Context, string, string) (tunnelhub.RuntimeSnapshot, error)
	SetAgentRuntimeForActor(context.Context, string, string, tunnelhub.RuntimeChange, store.Actor) (tunnelhub.RuntimeSnapshot, error)
}

type runtimeView struct {
	Revision            string           `json:"revision"`
	State               runtimeStateView `json:"state"`
	DefaultLogDirectory string           `json:"defaultLogDirectory,omitempty"`
	LogFallback         bool             `json:"logFallback,omitempty"`
}

type runtimeStateView struct {
	Debug        bool   `json:"debug"`
	LogOutput    string `json:"logOutput"`
	LogDirectory string `json:"logDirectory,omitempty"`
	LogFile      string `json:"logFile,omitempty"`
}

func writeRuntimeSnapshot(w http.ResponseWriter, snapshot tunnelhub.RuntimeSnapshot) {
	writeJSON(w, http.StatusOK, runtimeView{
		Revision: snapshot.Revision, DefaultLogDirectory: snapshot.DefaultLogDirectory, LogFallback: snapshot.LogFallback,
		State: runtimeStateView(snapshot.State),
	})
}

func (s *Server) agentRuntimeData(w http.ResponseWriter, r *http.Request, id string) {
	owner := r.Context().Value(requestKey{}).(requestInfo).userID
	snapshot, err := s.runtime.AgentRuntimeOwned(r.Context(), id, owner)
	if err != nil {
		status, code := agentRuntimeHTTPError(err)
		writeError(w, r, status, code)
		return
	}
	writeRuntimeSnapshot(w, snapshot)
}

func (s *Server) setAgentRuntime(w http.ResponseWriter, r *http.Request, id string) {
	const action = "device.runtime"
	var in struct {
		Revision     string  `json:"revision"`
		Reset        bool    `json:"reset"`
		Debug        *bool   `json:"debug"`
		LogOutput    *string `json:"logOutput"`
		LogDirectory *string `json:"logDirectory"`
	}
	if !readJSON(w, r, &in, "revision", "reset", "debug", "logOutput", "logDirectory") {
		return
	}
	hasFields := in.Debug != nil || in.LogOutput != nil || in.LogDirectory != nil
	actor := s.actor(r)
	attrs := []any{"owner_user_id", actor.UserID, "device_id", id, "reset", in.Reset}
	if !proto.ValidHeaderValue(in.Revision, 128) || in.Reset == hasFields {
		s.auditError(w, r, action, "error", http.StatusBadRequest, codeInvalidRequest, attrs...)
		return
	}
	snapshot, err := s.runtime.SetAgentRuntimeForActor(r.Context(), id, in.Revision,
		tunnelhub.RuntimeChange{Reset: in.Reset, Debug: in.Debug, LogOutput: in.LogOutput, LogDirectory: in.LogDirectory}, actor)
	if err != nil {
		if s.writeActorError(w, r, err) {
			s.audit(r, action, "denied", attrs...)
			return
		}
		status, code := agentRuntimeHTTPError(err)
		s.audit(r, action, "error", append(attrs, "error_code", code)...)
		problem := Problem{Status: status, Code: code}
		if wire, ok := errors.AsType[*tunnelhub.RuntimeWireError](err); ok {
			problem.Detail = limits.TruncateValidUTF8(s.redactor.Scrub(wire.Detail), 256)
		}
		writeProblem(w, r, problem)
		return
	}
	s.audit(r, action, "ok", append(attrs, "debug", snapshot.State.Debug, "log_output", snapshot.State.LogOutput)...)
	writeRuntimeSnapshot(w, snapshot)
}

var runtimeProblems = problemRules{
	{store.ErrInvalid, http.StatusNotFound, codeNotFound},
	{proto.ErrAgentRuntimeUnavailable, http.StatusConflict, "agent_runtime_unavailable"},
	{proto.ErrAgentRuntimeConflict, http.StatusConflict, "agent_runtime_conflict"},
	{proto.ErrAgentRuntimeBusy, http.StatusConflict, "agent_runtime_busy"},
	{proto.ErrAgentRuntimeRejected, http.StatusBadRequest, "agent_runtime_rejected"},
	{proto.ErrAgentRuntimeLogDestination, http.StatusBadRequest, "agent_runtime_log_destination"},
}

func agentRuntimeHTTPError(err error) (int, string) {
	return runtimeProblems.resolve(err, http.StatusServiceUnavailable, "agent_runtime_unconfirmed")
}
