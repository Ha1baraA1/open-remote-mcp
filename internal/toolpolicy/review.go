package toolpolicy

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/autoreview"
	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
)

// ReviewFunc reviews one authorized operation. Only configuration failures and
// cancellation stop the call; an inconclusive model request needs human review.
type ReviewFunc func(context.Context, store.ModelRequest) (store.ModelReview, error)

type reviewStore interface {
	ApprovalUpstreamForDevice(ctx context.Context, owner, deviceID string) (*autoreview.Config, string, error)
	DeviceOwned(ctx context.Context, id, owner string) (store.Device, error)
	RecordModelRequest(ctx context.Context, request store.ModelRequest, revision string) (bool, error)
}

var _ reviewStore = (*store.Store)(nil)

func NewReviewFunc(db *store.Store, redactor *config.Redactor, client *http.Client) ReviewFunc {
	return newReviewFunc(db, redactor, client)
}

func newReviewFunc(db reviewStore, redactor *config.Redactor, client *http.Client) ReviewFunc {
	return func(ctx context.Context, request store.ModelRequest) (store.ModelReview, error) {
		upstream, deviceRules, err := db.ApprovalUpstreamForDevice(ctx, request.Call.OwnerUserID, request.Target.DeviceID)
		if err != nil {
			return store.ModelReview{}, err
		}
		if upstream == nil {
			return store.ModelReview{ReasonCode: "not_configured"}, nil
		}
		var input autoreview.Input
		var ok bool
		if capName, isCap := device.ParseCapabilityTool(request.Tool); isCap {
			manifest, found := device.FindCapability(request.Target.Info.CapabilityManifests, capName)
			if !found {
				row, rowErr := db.DeviceOwned(ctx, request.Target.DeviceID, request.Call.OwnerUserID)
				if rowErr != nil && !errors.Is(rowErr, store.ErrInvalid) {
					return store.ModelReview{}, rowErr
				}
				if rowErr == nil {
					manifest, found = device.FindCapability(row.Capabilities, capName)
				}
			}
			if found {
				input, ok = ReviewCapabilityInput(redactor, manifest, request.Target.Info.Platform, request.Args, upstream.AdditionalInstructions, deviceRules)
			}
		} else {
			input, ok = ReviewInput(redactor, request.Tool, request.Target.Info.Platform, request.Args, upstream.AdditionalInstructions, deviceRules)
		}
		if !ok {
			return store.ModelReview{ReasonCode: "input_restricted"}, nil
		}
		reserved, err := db.RecordModelRequest(ctx, request, upstream.Revision)
		if err != nil {
			return store.ModelReview{}, err
		}
		if !reserved {
			return store.ModelReview{ReasonCode: "interrupted"}, nil
		}
		return ReviewOperation(ctx, *upstream, client, input)
	}
}

// ReviewOperation sends an operation prepared by ReviewInput. Previews share
// the live model request but never reserve, resolve, or dispatch an approval.
func ReviewOperation(ctx context.Context, upstream autoreview.Config, client *http.Client, input autoreview.Input) (store.ModelReview, error) {
	result := store.ModelReview{Revision: upstream.Revision, Model: upstream.Model}
	reviewCtx, cancel := context.WithTimeout(ctx, time.Duration(upstream.TimeoutSeconds)*time.Second)
	defer cancel()
	verdict, err := autoreview.New(upstream, client).Review(reviewCtx, input)
	switch {
	case ctx.Err() != nil:
		return result, ctx.Err()
	case errors.Is(reviewCtx.Err(), context.DeadlineExceeded), errors.Is(err, context.DeadlineExceeded):
		result.ReasonCode = "model_timeout"
	case errors.Is(err, autoreview.ErrInvalidInput):
		return store.ModelReview{ReasonCode: "input_restricted"}, nil
	case err != nil:
		result.ReasonCode = autoreview.FailureReason(err)
	default:
		result.ModelDecision, result.ReasonCode = verdict.Action, verdict.ReasonCode
	}
	return result, nil
}
