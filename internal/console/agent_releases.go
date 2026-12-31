package console

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
)

type UpdateService interface {
	SetTargets(context.Context, map[string]*agentrelease.Offer, map[string]string, store.Actor) error
}

type versionSummary struct {
	Version     string                   `json:"version"`
	PublishedAt time.Time                `json:"publishedAt"`
	Prerelease  bool                     `json:"prerelease"`
	SelectionID agentrelease.SelectionID `json:"selectionId"`
}

func (s *Server) releaseSource(ctx context.Context) (*agentrelease.Source, error) {
	base := s.cfg.AgentReleases
	if base == nil {
		return nil, nil
	}
	override, err := s.db.AgentReleaseURL(ctx)
	if err != nil {
		return nil, err
	}
	source, err := base.WithURL(override)
	if err != nil {
		// A deployment can change the allowed origin. In that case fall back
		// to its configured source so the console can still update the setting.
		return base, nil
	}
	return source, nil
}

func (s *Server) updateAgent(w http.ResponseWriter, r *http.Request, id string) *agentrelease.Agent {
	owner := r.Context().Value(requestKey{}).(requestInfo).userID
	d, err := s.db.DeviceOwned(r.Context(), id, owner)
	if !deviceLookupOK(w, r, err) {
		return nil
	}
	if d.Agent == nil || !d.Agent.CanUpdate {
		writeError(w, r, http.StatusConflict, "agent_updates_unsupported")
		return nil
	}
	return d.Agent
}

func (s *Server) deviceReleases(w http.ResponseWriter, r *http.Request, id string) {
	if agent := s.updateAgent(w, r, id); agent != nil {
		s.writeCompatibleVersions(w, r, []agentrelease.Agent{*agent})
	}
}

func (s *Server) batchReleases(w http.ResponseWriter, r *http.Request) {
	var in struct {
		DeviceIDs []string `json:"deviceIds"`
	}
	if !readJSON(w, r, &in, "deviceIds") {
		return
	}
	agents, ok := s.selectedReleaseAgents(w, r, in.DeviceIDs)
	if ok {
		s.writeCompatibleVersions(w, r, agents)
	}
}

func (s *Server) writeCompatibleVersions(w http.ResponseWriter, r *http.Request, agents []agentrelease.Agent) {
	source, ok := s.availableReleaseSource(w, r)
	if !ok {
		return
	}
	versions, err := source.ListVersions(r.Context(), agents)
	if err != nil {
		writeError(w, r, http.StatusBadGateway, "agent_release_catalog_unavailable")
		return
	}
	rows := mapRows(versions, func(v agentrelease.VersionSummary) versionSummary {
		return versionSummary(v)
	})
	writeJSON(w, http.StatusOK, map[string][]versionSummary{"versions": rows})
}

func (s *Server) selectedReleaseAgents(w http.ResponseWriter, r *http.Request, ids []string) ([]agentrelease.Agent, bool) {
	if len(ids) == 0 {
		writeError(w, r, http.StatusBadRequest, "agent_batch_invalid_devices")
		return nil, false
	}
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		if !store.ValidDeviceID(id) || seen[id] {
			writeError(w, r, http.StatusBadRequest, "agent_batch_invalid_devices")
			return nil, false
		}
		seen[id] = true
	}
	owner := r.Context().Value(requestKey{}).(requestInfo).userID
	devices, err := s.db.DevicesOwned(r.Context(), owner)
	if err != nil {
		writeError(w, r, http.StatusServiceUnavailable, "devices_unavailable")
		return nil, false
	}
	byID := make(map[string]store.Device, len(devices))
	for _, d := range devices {
		byID[d.ID] = d
	}
	agents := make([]agentrelease.Agent, 0, len(ids))
	for _, id := range ids {
		if _, found := byID[id]; !found {
			writeError(w, r, http.StatusNotFound, codeNotFound)
			return nil, false
		}
	}
	for _, id := range ids {
		d := byID[id]
		if d.Agent == nil || !d.Agent.CanUpdate {
			writeError(w, r, http.StatusConflict, "agent_batch_devices_changed")
			return nil, false
		}
		agents = append(agents, *d.Agent)
	}
	return agents, true
}

func (s *Server) updateDeviceTarget(w http.ResponseWriter, r *http.Request, id string) {
	const action = "device.update_target"
	var in struct {
		Version     json.RawMessage           `json:"version"`
		SelectionID *agentrelease.SelectionID `json:"selectionId"`
	}
	if !readJSON(w, r, &in, "selectionId") {
		return
	}
	var version *string
	if len(in.Version) == 0 || json.Unmarshal(in.Version, &version) != nil ||
		version != nil && !agentrelease.ValidVersion(*version) {
		writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
		return
	}
	actor := s.actor(r)
	attrs := []any{"owner_user_id", actor.UserID, "device_id", id}
	generations := map[string]string{id: expectedGeneration(r)}
	if version == nil {
		if in.SelectionID != nil {
			writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
			return
		}
		err := s.updates.SetTargets(r.Context(), map[string]*agentrelease.Offer{id: nil}, generations, actor)
		if s.deviceMutationOK(w, r, action, err, attrs...) {
			writeJSON(w, http.StatusOK, ActionResult{OK: true, NoticeCode: "device_update_cleared"})
		}
		return
	}
	agent := s.updateAgent(w, r, id)
	if agent == nil {
		return
	}
	if in.SelectionID == nil || !in.SelectionID.Valid() {
		writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
		return
	}
	source, ok := s.availableReleaseSource(w, r)
	if !ok {
		return
	}
	attrs = append(attrs, "version", *version)
	offers, err := source.OffersForSelection(r.Context(), *version, *in.SelectionID, []agentrelease.Agent{*agent})
	if err != nil {
		s.writeUpdateReleaseError(w, r, err, action, "agent_release_unavailable", attrs)
		return
	}
	err = s.updates.SetTargets(r.Context(), map[string]*agentrelease.Offer{id: &offers[0]}, generations, actor)
	if s.deviceMutationOK(w, r, action, err, attrs...) {
		writeJSON(w, http.StatusOK, ActionResult{OK: true, NoticeCode: "device_update_saved"})
	}
}

func (s *Server) writeUpdateReleaseError(w http.ResponseWriter, r *http.Request, err error, action, code string, attrs []any) {
	status := http.StatusBadGateway
	if errors.Is(err, agentrelease.ErrReleaseSelectionChanged) {
		status, code = http.StatusConflict, "agent_release_selection_changed"
	}
	s.auditError(w, r, action, "error", status, code, attrs...)
}

func (s *Server) availableReleaseSource(w http.ResponseWriter, r *http.Request) (*agentrelease.Source, bool) {
	source, err := s.releaseSource(r.Context())
	if err != nil {
		writeError(w, r, http.StatusServiceUnavailable, "agent_release_catalog_unavailable")
		return nil, false
	}
	if source == nil {
		writeError(w, r, http.StatusServiceUnavailable, "agent_updates_unconfigured")
		return nil, false
	}
	return source, true
}

func (s *Server) updateDeviceTargets(w http.ResponseWriter, r *http.Request) {
	const action = "device.update_targets"
	var in struct {
		DeviceIDs   []string                  `json:"deviceIds"`
		Generations map[string]string         `json:"generations"`
		Version     json.RawMessage           `json:"version"`
		SelectionID *agentrelease.SelectionID `json:"selectionId"`
	}
	if !readJSON(w, r, &in, "deviceIds", "selectionId") {
		return
	}
	var version *string
	if len(in.Version) == 0 || json.Unmarshal(in.Version, &version) != nil {
		writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
		return
	}
	if version != nil && !agentrelease.ValidVersion(*version) {
		writeError(w, r, http.StatusBadRequest, "agent_version_invalid")
		return
	}
	agents, ok := s.selectedReleaseAgents(w, r, in.DeviceIDs)
	if !ok {
		return
	}
	actor := s.actor(r)
	attrs := []any{"owner_user_id", actor.UserID, "device_ids", in.DeviceIDs}
	if version == nil {
		if in.SelectionID != nil {
			writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
			return
		}
		targets := make(map[string]*agentrelease.Offer, len(in.DeviceIDs))
		for _, id := range in.DeviceIDs {
			targets[id] = nil
		}
		err := s.updates.SetTargets(r.Context(), targets, in.Generations, actor)
		if errors.Is(err, store.ErrInvalid) {
			s.auditError(w, r, action, "error", http.StatusConflict, "agent_batch_devices_changed", attrs...)
			return
		}
		if s.deviceMutationOK(w, r, action, err, attrs...) {
			writeJSON(w, http.StatusOK, ActionResult{OK: true, NoticeCode: "agent_targets_cleared"})
		}
		return
	}
	if in.SelectionID == nil || !in.SelectionID.Valid() {
		writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
		return
	}
	source, ok := s.availableReleaseSource(w, r)
	if !ok {
		return
	}
	attrs = append(attrs, "version", *version)
	offers, err := source.OffersForSelection(r.Context(), *version, *in.SelectionID, agents)
	if err != nil {
		s.writeUpdateReleaseError(w, r, err, action, "agent_batch_release_unavailable", attrs)
		return
	}
	targets := make(map[string]*agentrelease.Offer, len(in.DeviceIDs))
	for i, id := range in.DeviceIDs {
		targets[id] = &offers[i]
	}
	err = s.updates.SetTargets(r.Context(), targets, in.Generations, actor)
	if errors.Is(err, store.ErrInvalid) {
		s.auditError(w, r, action, "error", http.StatusConflict, "agent_batch_devices_changed", attrs...)
		return
	}
	if s.deviceMutationOK(w, r, action, err, attrs...) {
		writeJSON(w, http.StatusOK, ActionResult{OK: true, NoticeCode: "agent_targets_saved"})
	}
}
