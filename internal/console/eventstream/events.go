package eventstream

import (
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
)

const maxPayload = 512

// Event carries a Console invalidation signal. Each event name has a fixed JSON shape.
type Event struct {
	Name string
	Data json.RawMessage
}

// Frame holds an encoded SSE payload. A terminal frame ends the subscription.
type Frame struct {
	Name, Data string
	Terminal   bool
}

var (
	resyncEvent  = Frame{Name: "resync", Data: "{}"}
	revokedEvent = Frame{Name: "session", Data: `{"action":"revoked"}`, Terminal: true}
	tokensEvent  = Frame{Name: "tokens", Data: "{}"}
)

// Ready encodes the initial snapshot for a newly authenticated stream.
func Ready(snapshot any) (Frame, error) { return encodeFrame("ready", snapshot) }

// Revoked ends a stream whose session failed revalidation.
func Revoked() Frame { return revokedEvent }

// PublishUser distributes an invalidation to an owner's Console streams.
func (b *Broker) PublishUser(userID string, event Event) {
	if ev, ok := validateEvent(event); userID != "" && ok {
		b.publishUser(userID, "", ev)
	}
}

// PublishSession targets a specific builtin session of the owner.
func (b *Broker) PublishSession(userID, sessionHash string, event Event) {
	if ev, ok := validateEvent(event); userID != "" && sessionHash != "" && ok {
		b.publishUser(userID, sessionHash, ev)
	}
}

// PublishAll broadcasts the generic resync signal.
func (b *Broker) PublishAll(event Event) {
	if event.Name == "resync" && decodeStreamData(event.Data, &struct{}{}) {
		b.ResyncAll()
	}
}

func (b *Broker) SessionRevoked(userID, sessionHash string) {
	b.publishUser(userID, sessionHash, revokedEvent)
}

// RevokeSessionsBefore closes streams authenticated before the committed epoch.
func (b *Broker) RevokeSessionsBefore(userID string, epoch int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, sub := range b.byUser[userID] {
		if sub.sessionEpoch < epoch {
			sub.enqueue(revokedEvent)
		}
	}
}

func (b *Broker) SessionSudoUpdated(userID, sessionHash string, until time.Time) {
	if userID == "" || sessionHash == "" || until.IsZero() {
		return
	}
	ev, err := encodeFrame("session", sessionEventData{Action: "sudo_updated", SudoUntil: &until})
	if err == nil {
		b.publishUser(userID, sessionHash, ev)
	}
}

func (b *Broker) GrantRevoked(userID, grantID, reason string) {
	b.publishResource(userID, "grants", &grantEventData{GrantID: grantID, Reason: reason})
}

func (b *Broker) GrantScopeUpdated(userID, grantID string) {
	b.publishResource(userID, "grants", &grantEventData{GrantID: grantID, Reason: "scope_updated"})
}

func (b *Broker) DeviceChanged(userID, id, kind string) {
	b.publishResource(userID, "devices", &deviceEventData{DeviceID: id, Kind: kind})
}

func (b *Broker) DeviceUpdated(userID, id string) {
	b.DeviceChanged(userID, id, "updated")
}

func (b *Broker) ConfigChanged(userID, id, status string, revision int64) {
	if status == "" {
		b.ResyncUser(userID)
		return
	}
	b.publishResource(userID, "device_config", &configEventData{DeviceID: id, Status: status, StateRevision: &revision})
}

func (b *Broker) JobChanged(userID, jobID, status string, lastSeq int64, progressOnly bool) {
	b.publishResource(userID, "jobs", &jobEventData{JobID: jobID, Status: status, LastSeq: &lastSeq, ProgressOnly: progressOnly})
}

func (b *Broker) ApprovalChanged(userID string, pending, delta int) {
	b.publishResource(userID, "approvals", &approvalEventData{PendingCount: &pending, Delta: &delta})
}

func (b *Broker) DevicePoliciesChanged(userID string) {
	b.publishResource(userID, "policies", &policyEventData{Scope: "device"})
}

func (b *Broker) GlobalPoliciesChanged() {
	ev, _ := encodeFrame("policies", policyEventData{Scope: "global"})
	b.broadcast(ev)
}

func (b *Broker) AccessTokensChanged(userID string) {
	b.publishUser(userID, "", tokensEvent)
}

func (b *Broker) publishResource(userID, name string, data eventPayload) {
	if userID != "" && data.valid() {
		ev, _ := encodeFrame(name, data)
		b.publishUser(userID, "", ev)
	}
}

func (b *Broker) ResyncUser(userID string) {
	b.publishUser(userID, "", resyncEvent)
}

func (b *Broker) ResyncAll() {
	b.broadcast(resyncEvent)
}

type eventPayload interface{ valid() bool }

type deviceEventData struct {
	DeviceID string `json:"deviceId"`
	Kind     string `json:"kind"`
}

func (d *deviceEventData) valid() bool {
	return validEventID(d.DeviceID) && slices.Contains([]string{"online", "offline", "updated", "deleted"}, d.Kind)
}

type configEventData struct {
	DeviceID      string `json:"deviceId"`
	StateRevision *int64 `json:"stateRevision"`
	Status        string `json:"status"`
}

func (d *configEventData) valid() bool {
	return validEventID(d.DeviceID) && d.StateRevision != nil && *d.StateRevision >= 0 &&
		slices.Contains([]string{"unmanaged", "applied", "queued", "publishing", "rejected", "conflict", "unconfirmed", "diverged"}, d.Status)
}

type approvalEventData struct {
	PendingCount *int `json:"pendingCount"`
	Delta        *int `json:"delta"`
}

func (d *approvalEventData) valid() bool {
	return d.PendingCount != nil && *d.PendingCount >= 0 && d.Delta != nil
}

type jobEventData struct {
	JobID        string `json:"jobId"`
	Status       string `json:"status"`
	LastSeq      *int64 `json:"lastSeq"`
	ProgressOnly bool   `json:"progressOnly,omitempty"`
}

func (d *jobEventData) valid() bool {
	return validEventID(d.JobID) && d.LastSeq != nil && *d.LastSeq >= 0 &&
		slices.Contains([]string{"pending_approval", "queued", "running", "orphaned", "succeeded", "failed", "cancelled", "denied", "approval_timeout"}, d.Status)
}

type grantEventData struct {
	GrantID string `json:"grantId"`
	Reason  string `json:"reason"`
}

func (d *grantEventData) valid() bool {
	return validEventID(d.GrantID) && slices.Contains([]string{"revoke_endpoint", "code_replay", "refresh_replay", "console_revoke", "scope_updated"}, d.Reason)
}

type policyEventData struct {
	Scope string `json:"scope"`
}

func (d *policyEventData) valid() bool {
	return d.Scope == "device" || d.Scope == "global"
}

type sessionEventData struct {
	Action    string     `json:"action"`
	SudoUntil *time.Time `json:"sudoUntil,omitempty"`
}

func (d *sessionEventData) valid() bool {
	switch d.Action {
	case "revoked":
		return d.SudoUntil == nil
	case "sudo_updated":
		return d.SudoUntil != nil && !d.SudoUntil.IsZero()
	default:
		return false
	}
}

func validEventID(id string) bool {
	const allowed = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"
	return id != "" && len(id) <= 128 && strings.TrimLeft(id, allowed) == ""
}

func encodeFrame(name string, data any) (Frame, error) {
	body, err := json.Marshal(data)
	return Frame{Name: name, Data: string(body)}, err
}

func decodeStreamData(raw json.RawMessage, dst any) bool {
	return len(raw) <= maxPayload && strictjson.DecodeBytes(raw, dst, strictjson.Options{
		MaxDepth: 1, RequireExactFieldNames: true,
	}) == nil
}

func validateEvent(ev Event) (Frame, bool) {
	var data eventPayload
	switch ev.Name {
	case "devices":
		data = &deviceEventData{}
	case "device_config":
		data = &configEventData{}
	case "approvals":
		data = &approvalEventData{}
	case "jobs":
		data = &jobEventData{}
	case "grants":
		data = &grantEventData{}
	case "policies":
		data = &policyEventData{}
	case "tokens":
		return tokensEvent, decodeStreamData(ev.Data, &struct{}{})
	case "session":
		data = &sessionEventData{}
	case "resync":
		return resyncEvent, decodeStreamData(ev.Data, &struct{}{})
	default:
		return Frame{}, false
	}
	if !decodeStreamData(ev.Data, data) || !data.valid() {
		return Frame{}, false
	}
	if d, ok := data.(*sessionEventData); ok && d.Action == "revoked" {
		return revokedEvent, true
	}
	event, err := encodeFrame(ev.Name, data)
	return event, err == nil
}
