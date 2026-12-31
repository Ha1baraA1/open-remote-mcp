// Package agentupdate stages and activates a verified Agent release on the local host.
package agentupdate

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
)

type Options struct {
	Version        string
	Variant        string
	TunnelProto    int
	RestartArgs    []string
	RestartEnv     []string
	Verifier       *agentrelease.Verifier
	AllowedOrigins []string
	Logger         *slog.Logger
}

type platformState interface {
	close()
	runningIdentity() (fileID, error)
	readRecord() (*updateRecord, error)
	createCandidate(name string) (*os.File, fileID, error)
	candidateExecPath(name string) string
	writeRecord(record updateRecord) error
	verifyCandidate(name string, expected fileID, offer agentrelease.Offer) (*os.File, error)
	activate(executable *os.File, record updateRecord) error
	removeRecord(record updateRecord) error
	syncAfterNoRecord() error
}

type Installer struct {
	path, statePath  string
	version, variant string
	args, restartEnv []string
	client           *http.Client
	verifier         *agentrelease.Verifier
	origins          agentrelease.AllowedOrigins
	log              *slog.Logger
	platform         platformInstaller
}

// New identifies the running installation. Only a successful activation uses
// the supplied restart environment. Fetches and build checks are isolated.
func New(opts Options) (*Installer, error) {
	if !supportsUpdates {
		return nil, ErrUnsupported
	}
	if opts.Variant == "" {
		opts.Variant = agentrelease.DefaultVariant
	}
	build := agentrelease.Agent{
		Version: opts.Version, OS: runtime.GOOS, Arch: runtime.GOARCH, Variant: opts.Variant,
	}
	if !build.Valid() || opts.TunnelProto < 1 || len(opts.RestartArgs) == 0 {
		return nil, errors.New("valid Agent build identity and restart arguments are required")
	}
	origins, err := agentrelease.ParseAllowedOrigins(opts.AllowedOrigins)
	if err != nil {
		return nil, err
	}
	path, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("locate Agent executable: %w", err)
	}
	path, err = filepath.EvalSymlinks(path)
	if err != nil {
		return nil, fmt.Errorf("resolve Agent executable: %w", err)
	}
	i := &Installer{
		path: path, statePath: filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".update"),
		version: opts.Version, variant: opts.Variant,
		args: slices.Clone(opts.RestartArgs), restartEnv: append([]string{}, opts.RestartEnv...),
		client: newDownloadClient(), verifier: opts.Verifier, origins: origins, log: opts.Logger,
	}
	if i.log == nil {
		i.log = slog.Default()
	}
	if err := i.initializePlatform(); err != nil {
		return nil, err
	}
	return i, nil
}

func (i *Installer) ProtectedPaths() []string { return []string{i.path, i.statePath} }

func (i *Installer) validateOffer(offer agentrelease.Offer) error {
	build := agentrelease.Agent{OS: runtime.GOOS, Arch: runtime.GOARCH, Variant: i.variant}
	if !offer.Valid() || !offer.Matches(build) || offer.Version == i.version {
		return &Error{Reason: ReasonInvalidOffer, Err: errors.New("invalid Agent update target")}
	}
	if i.verifier != nil {
		if err := i.verifier.VerifyOffer(offer); err != nil {
			return &Error{Reason: ReasonSignatureInvalid, Err: err}
		}
	}
	if !i.origins.AllowsURL(offer.URL) {
		return &Error{Reason: ReasonInvalidOffer, Err: errors.New("Agent release origin is not allowed")}
	}
	return nil
}

// Prepare stages and checks a release. The caller must activate or discard the
// preparation to release its transaction lock.
func (i *Installer) Prepare(ctx context.Context, offer agentrelease.Offer) (_ func() error, _ func(), err error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, &Error{Reason: ReasonCanceled, Err: err}
	}
	if err := i.validateOffer(offer); err != nil {
		return nil, nil, err
	}
	var state platformState
	if err := retryPlatformConflict(ctx, func() error {
		var openErr error
		state, openErr = i.openLockedState(true)
		return openErr
	}); err != nil {
		return nil, nil, withContextReason(ctx, ReasonIOError, err)
	}

	prepared := false
	defer func() {
		if !prepared {
			state.close()
		}
	}()
	var current fileID
	if err := retryPlatformConflict(ctx, func() error {
		var inspectErr error
		current, inspectErr = i.confirmRunning(state)
		return inspectErr
	}); err != nil {
		return nil, nil, withContextReason(ctx, ReasonIOError, err)
	}
	var nonce [16]byte
	rand.Read(nonce[:])
	record := updateRecord{Nonce: hex.EncodeToString(nonce[:]), Version: offer.Version, Old: current}
	stage, id, err := state.createCandidate(record.candidate())
	if err != nil {
		return nil, nil, withContextReason(ctx, ReasonIOError, err)
	}
	if !id.valid() || id == current {
		err := errors.New("filesystem did not provide a distinct candidate file identity")
		return nil, nil, withContextReason(ctx, ReasonIOError, errors.Join(err, stage.Close()))
	}
	record.New = id
	defer func() {
		if !prepared {
			err = errors.Join(err, state.removeRecord(record))
		}
	}()
	if err := state.writeRecord(record); err != nil {
		return nil, nil, withContextReason(ctx, ReasonIOError, errors.Join(err, stage.Close()))
	}
	err = download(ctx, i.client, stage, offer)
	if err == nil {
		err = stage.Sync()
	}
	if err := errors.Join(err, stage.Close()); err != nil {
		return nil, nil, withContextReason(ctx, ReasonIOError, err)
	}
	executable, err := state.verifyCandidate(record.candidate(), record.New, offer)
	if err != nil {
		return nil, nil, withContextReason(ctx, ReasonIOError, err)
	}
	err = checkBuildInfo(ctx, state.candidateExecPath(record.candidate()), offer, executable, record.New)
	if executable != nil {
		err = errors.Join(err, executable.Close())
	}
	if err != nil {
		return nil, nil, withContextReason(ctx, ReasonIOError, err)
	}
	activate, discard := i.preparation(state, record, offer)
	prepared = true
	return activate, discard, nil
}

func (i *Installer) preparation(state platformState, record updateRecord, offer agentrelease.Offer) (func() error, func()) {
	var mu sync.Mutex
	consumed := false
	activate := func() error {
		mu.Lock()
		defer mu.Unlock()
		if consumed {
			return &Error{Reason: ReasonActivateFailed, Err: errors.New("Agent update preparation is closed")}
		}
		consumed = true
		defer state.close()

		current, err := state.runningIdentity()
		if err == nil && current != record.Old {
			err = errors.New("Agent installation changed during update")
		}
		if err != nil {
			return withReason(ReasonActivateFailed, errors.Join(err, state.removeRecord(record)))
		}
		executable, err := state.verifyCandidate(record.candidate(), record.New, offer)
		if err != nil {
			return withReason(ReasonActivateFailed, errors.Join(err, state.removeRecord(record)))
		}
		if executable != nil {
			defer executable.Close()
		}
		return withReason(ReasonActivateFailed, state.activate(executable, record))
	}
	discard := func() {
		mu.Lock()
		defer mu.Unlock()
		if consumed {
			return
		}
		consumed = true
		defer state.close()
		if err := state.removeRecord(record); err != nil && i.log != nil {
			i.log.Warn("could not discard prepared Agent update", "error", err)
		}
	}
	return activate, discard
}

// Confirm cleans up an interrupted preparation or a registered replacement.
func (i *Installer) Confirm() error { return i.ConfirmContext(context.Background()) }

// ConfirmContext permits shutdown while waiting for a previous process.
func (i *Installer) ConfirmContext(ctx context.Context) error {
	return retryPlatformConflict(ctx, func() error {
		state, err := i.openLockedState(false)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		defer state.close()
		_, err = i.confirmRunning(state)
		return err
	})
}

func (i *Installer) confirmRunning(state platformState) (fileID, error) {
	current, err := state.runningIdentity()
	if err != nil {
		return fileID{}, err
	}
	return current, i.cleanPrevious(state, current)
}

func (i *Installer) cleanPrevious(state platformState, current fileID) error {
	record, err := state.readRecord()
	if err != nil {
		return err
	}
	if record == nil {
		return state.syncAfterNoRecord()
	}
	if current == record.New && i.version != record.Version {
		return errors.New("Agent update record does not match the running release")
	}
	if err := state.removeRecord(*record); err != nil {
		return err
	}
	if current != record.Old && current != record.New && i.log != nil {
		i.log.Warn("retired stale Agent update transaction after external binary replacement")
	}
	return nil
}

// retryTransient preserves the last conflict if the context expires while waiting.
func retryTransient(ctx context.Context, interval time.Duration, retryable func(error) bool, action func() error) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := action()
		if err == nil || !retryable(err) {
			return err
		}
		select {
		case <-ctx.Done():
			return errors.Join(err, ctx.Err())
		case <-time.After(interval):
		}
	}
}
