package agentupdate

import (
	"context"
	"errors"
)

// Reason is the stable update failure category sent over the tunnel.
type Reason string

const (
	ReasonInvalidOffer     Reason = "invalid_offer"
	ReasonSignatureInvalid Reason = "signature_invalid"
	ReasonDownloadFailed   Reason = "download_failed"
	ReasonChecksumMismatch Reason = "checksum_mismatch"
	ReasonVersionMismatch  Reason = "version_mismatch"
	ReasonIOError          Reason = "io_error"
	ReasonActivateFailed   Reason = "activate_failed"
	ReasonCanceled         Reason = "canceled"
)

// Error reports an update failure and keeps its cause available for inspection.
type Error struct {
	Reason Reason
	Err    error
}

func (e *Error) Error() string {
	if e.Err == nil {
		return string(e.Reason)
	}
	return string(e.Reason) + ": " + e.Err.Error()
}

func (e *Error) Unwrap() error { return e.Err }

// ErrUnsupported indicates that the platform cannot replace a running Agent.
var ErrUnsupported = errors.New("Agent self-update is unsupported on this platform")

func withReason(reason Reason, err error) error {
	if err == nil {
		return nil
	}
	var failure *Error
	if errors.As(err, &failure) {
		return err
	}
	return &Error{Reason: reason, Err: err}
}

func withContextReason(ctx context.Context, reason Reason, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return &Error{Reason: ReasonCanceled, Err: errors.Join(ctxErr, err)}
	}
	return withReason(reason, err)
}
