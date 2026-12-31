package toolpolicy

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
)

const maxApprovalArgsPreview = limits.MaxReviewPayloadBytes

// AsyncApprovalStore provides owner-scoped access to pending job approvals.
type AsyncApprovalStore interface {
	// PendingForUser returns live approvals with bounded argument previews.
	PendingForUser(ctx context.Context, userID string) ([]ApprovalItem, error)
	PendingCountForUser(ctx context.Context, userID string) (int, error)
	ResolveApproval(ctx context.Context, userID, jobID string, approve bool, source ApprovalSource) error
	ResolveApprovalForActor(ctx context.Context, actor store.Actor, jobID string, approve bool, source ApprovalSource) (ApprovalItem, error)
	// ListPendingAudit reads only metadata for pending job approvals.
	ListPendingAudit(ctx context.Context) ([]ApprovalItem, error)
}

// ApprovalItem is the view shared by synchronous calls and asynchronous jobs.
type ApprovalItem struct {
	ID              string
	Mode            string // "sync" or "async"
	OwnerUserID     string
	DeviceID        string
	ToolName        string
	ClientID        string
	GrantID         string
	RequestID       string
	Args            json.RawMessage // Bounded JSON preview. Nil in audit views.
	ArgsBytes       int64
	ArgsTruncated   bool
	CreatedAt       time.Time
	ExpiresAt       time.Time
	ReasonCode      string
	OnTimeout       string
	Scope           device.ApprovalScope
	CredentialBound bool
}

type ApprovalHub struct {
	human *HumanQueue
	async AsyncApprovalStore
}

// NewApprovalHub combines a human queue with an optional job approval store.
func NewApprovalHub(human *HumanQueue, async AsyncApprovalStore) *ApprovalHub {
	return &ApprovalHub{human: human, async: async}
}

func (h *ApprovalHub) ListForUser(ctx context.Context, userID string) ([]ApprovalItem, error) {
	if userID == "" {
		return nil, store.ErrNotFound
	}
	var jobs []ApprovalItem
	if h.async != nil {
		var err error
		jobs, err = h.async.PendingForUser(ctx, userID)
		if err != nil {
			return nil, err
		}
	}
	pending := h.human.PendingPreviewForUser(userID, maxApprovalArgsPreview)
	items := make([]ApprovalItem, 0, len(pending)+len(jobs))
	for _, request := range pending {
		items = append(items, syncApprovalItem(request))
	}
	for _, job := range jobs {
		if job.OwnerUserID == userID {
			job.Mode = "async"
			items = append(items, job)
		}
	}
	slices.SortStableFunc(items, compareApprovalExpiry)
	return items, nil
}

func (h *ApprovalHub) CountForUser(ctx context.Context, userID string) (int, error) {
	if userID == "" {
		return 0, store.ErrNotFound
	}
	count := h.human.PendingCountForUser(userID)
	if h.async == nil {
		return count, nil
	}
	jobs, err := h.async.PendingCountForUser(ctx, userID)
	if err != nil {
		return 0, err
	}
	return count + jobs, nil
}

// ResolveForUser reports inaccessible or expired requests as store.ErrNotFound.
func (h *ApprovalHub) ResolveForUser(ctx context.Context, userID, id string, approve bool) error {
	if userID == "" {
		return store.ErrNotFound
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if store.ValidJobID(id) {
		if h.async == nil {
			return store.ErrNotFound
		}
		err := h.async.ResolveApproval(ctx, userID, id, approve, ApprovalHuman)
		if errors.Is(err, store.ErrDenied) || errors.Is(err, store.ErrConflict) || errors.Is(err, store.ErrNotFound) {
			return store.ErrNotFound
		}
		return err
	}
	_, err := h.resolveSynchronous(ctx, userID, id, approve, nil)
	return err
}

// ResolveForActor verifies synchronous decisions at the in-memory queue
// boundary and asynchronous decisions in the job transaction.
func (h *ApprovalHub) ResolveForActor(ctx context.Context, checkActor func(context.Context, store.Actor) error, actor store.Actor, id string, approve bool) (ApprovalItem, error) {
	if store.ValidJobID(id) {
		if h.async == nil {
			return ApprovalItem{}, store.ErrNotFound
		}
		item, err := h.async.ResolveApprovalForActor(ctx, actor, id, approve, ApprovalHuman)
		if errors.Is(err, store.ErrDenied) || errors.Is(err, store.ErrConflict) {
			return ApprovalItem{}, store.ErrNotFound
		}
		return item, err
	}
	return h.resolveSynchronous(ctx, actor.UserID, id, approve, func() error { return checkActor(ctx, actor) })
}

func (h *ApprovalHub) resolveSynchronous(ctx context.Context, userID, id string, approve bool, verify func() error) (ApprovalItem, error) {
	pending, resolved, err := h.human.resolvePendingForUser(ctx, userID, id, approve, verify)
	if err != nil {
		return ApprovalItem{}, err
	}
	if resolved {
		return syncApprovalItem(pending), nil
	}
	if err := ctx.Err(); err != nil {
		return ApprovalItem{}, err
	}
	return ApprovalItem{}, store.ErrNotFound
}

// ListAudit returns only approval metadata across accounts.
func (h *ApprovalHub) ListAudit(ctx context.Context) ([]ApprovalItem, error) {
	var jobs []ApprovalItem
	if h.async != nil {
		var err error
		jobs, err = h.async.ListPendingAudit(ctx)
		if err != nil {
			return nil, err
		}
	}
	pending := h.human.PendingAudit()
	items := make([]ApprovalItem, 0, len(pending)+len(jobs))
	for _, request := range pending {
		items = append(items, syncApprovalItem(request))
	}
	for _, job := range jobs {
		job.Mode = "async"
		job.Args = nil
		job.Scope = device.ApprovalScope{}
		job.CredentialBound = false
		items = append(items, job)
	}
	slices.SortStableFunc(items, compareApprovalExpiry)
	return items, nil
}

func syncApprovalItem(p Pending) ApprovalItem {
	return ApprovalItem{
		ID: p.ID, Mode: "sync", OwnerUserID: p.OwnerUserID, DeviceID: p.DeviceID,
		ToolName: p.ToolName, ClientID: p.ClientID, GrantID: p.GrantID, RequestID: p.RequestID,
		Args: p.Args, ArgsBytes: int64(p.ArgsBytes), ArgsTruncated: p.ArgsTruncated,
		CreatedAt: p.CreatedAt, ExpiresAt: p.ExpiresAt, Scope: p.Scope, CredentialBound: p.CredentialBound,
		ReasonCode: p.ReasonCode, OnTimeout: p.OnTimeout,
	}
}

func compareApprovalExpiry(a, b ApprovalItem) int {
	return a.ExpiresAt.Compare(b.ExpiresAt)
}
