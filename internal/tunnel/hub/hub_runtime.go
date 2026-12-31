package hub

import (
	"context"
	"crypto/rand"
	"errors"
	"slices"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

// RuntimeSnapshot joins confirmed Agent state with Hub-side revision and
// startup defaults. The revision is never sent to the Agent.
type RuntimeSnapshot struct {
	Revision            string
	State               proto.RuntimeState
	DefaultLogDirectory string
	LogFallback         bool
}

// RuntimeChange contains the fields supplied by the caller. Omitted fields
// keep their current values when the requested revision still matches.
type RuntimeChange struct {
	Reset        bool
	Debug        *bool
	LogOutput    *string
	LogDirectory *string
}

type RuntimeWireError struct {
	Detail string
	cause  error
}

func (e *RuntimeWireError) Error() string { return e.cause.Error() }
func (e *RuntimeWireError) Unwrap() error { return e.cause }

type RuntimeController struct {
	*deviceAccess
}

// The device gate protects the confirmed settings and isolation paths.
type runtimeSession struct {
	exchange      Exchange[proto.RuntimeAck]
	snapshot      RuntimeSnapshot
	isolatedPaths []string
}

func (s *runtimeSession) init(boot proto.RuntimeBoot, isolatedPaths []string) {
	s.snapshot = RuntimeSnapshot{
		Revision: rand.Text(), State: boot.RuntimeState, DefaultLogDirectory: boot.DefaultLogDirectory,
	}
	s.isolatedPaths = slices.Clone(isolatedPaths)
}

// AgentRuntimeOwned returns the current connection's last confirmed state.
func (c *RuntimeController) AgentRuntimeOwned(ctx context.Context, id, owner string) (RuntimeSnapshot, error) {
	unlock, err := c.gates.Lock(ctx, id)
	if err != nil {
		return RuntimeSnapshot{}, err
	}
	defer unlock()
	s, err := c.ownedSessionLocked(ctx, id, owner)
	if err != nil {
		return RuntimeSnapshot{}, err
	}
	return s.runtime.snapshot, nil
}

func (change RuntimeChange) apply(state proto.RuntimeState) proto.RuntimeSet {
	if change.Reset {
		return proto.RuntimeSet{Reset: true}
	}
	request := proto.RuntimeSet{Debug: state.Debug, LogOutput: state.LogOutput, LogDirectory: state.LogDirectory}
	if change.Debug != nil {
		request.Debug = *change.Debug
	}
	if change.LogOutput != nil {
		request.LogOutput = *change.LogOutput
		if request.LogOutput == "stdout" {
			request.LogDirectory = ""
		}
	}
	if change.LogDirectory != nil {
		request.LogDirectory = *change.LogDirectory
	}
	return request
}

// SetAgentRuntimeForActor returns success only after persisting the matching acknowledgement.
func (c *RuntimeController) SetAgentRuntimeForActor(ctx context.Context, id, revision string, change RuntimeChange, actor store.Actor) (RuntimeSnapshot, error) {
	if !store.ValidDeviceID(id) || !proto.ValidHeaderValue(revision, 128) {
		return RuntimeSnapshot{}, proto.ErrAgentRuntimeRejected
	}
	ctx, cancel := context.WithTimeout(ctx, proto.AgentRuntimeTimeout)
	defer cancel()
	call, defaultLogDir, err := c.beginOwned(ctx, id, revision, change, actor)
	if err != nil {
		return RuntimeSnapshot{}, err
	}
	ack, err := call.Wait(ctx)
	if err != nil {
		return RuntimeSnapshot{}, runtimeExchangeError(err)
	}
	if ack.Error != nil {
		return RuntimeSnapshot{}, &RuntimeWireError{Detail: ack.Error.Message, cause: proto.RuntimeAckError(ack.Error.Code)}
	}
	return RuntimeSnapshot{Revision: call.id, State: *ack.State, DefaultLogDirectory: defaultLogDir}, nil
}

func (c *RuntimeController) beginOwned(ctx context.Context, id, revision string, change RuntimeChange, actor store.Actor) (*ExchangeCall[proto.RuntimeAck], string, error) {
	unlock, err := c.gates.Lock(ctx, id)
	if err != nil {
		return nil, "", proto.ErrAgentRuntimeUnavailable
	}
	defer unlock()
	s, err := c.ownedSessionLocked(ctx, id, actor.UserID)
	if err != nil {
		return nil, "", err
	}
	current := s.runtime.snapshot
	if current.Revision != revision {
		return nil, "", proto.ErrAgentRuntimeConflict
	}
	request := change.apply(current.State)
	if !request.Valid(s.Device.Agent.OS == "windows") ||
		(request.LogOutput == "file" && request.LogDirectory == "" && current.DefaultLogDirectory == "") {
		return nil, "", proto.ErrAgentRuntimeRejected
	}
	if err := c.db.CheckActor(ctx, actor); err != nil {
		if errors.Is(err, store.ErrInvalid) {
			err = store.ErrForbidden
		}
		return nil, "", err
	}
	if ctx.Err() != nil {
		return nil, "", proto.ErrAgentRuntimeUnavailable
	}
	call, err := s.runtime.exchange.Begin(ctx, s, proto.KindRuntimeSet, request)
	return call, current.DefaultLogDirectory, runtimeExchangeError(err)
}

func (c *RuntimeController) ownedSessionLocked(ctx context.Context, id, owner string) (*Session, error) {
	row, err := c.db.DeviceOwned(ctx, id, owner)
	if err != nil {
		return nil, err
	}
	s := c.registry.sessionFor(row)
	if s == nil || !s.route.CanDispatch() {
		return nil, proto.ErrAgentRuntimeUnavailable
	}
	return s, nil
}

func runtimeExchangeError(err error) error {
	switch {
	case errors.Is(err, ErrExchangeUnavailable):
		return proto.ErrAgentRuntimeUnavailable
	case errors.Is(err, ErrExchangeUnconfirmed):
		return proto.ErrAgentRuntimeUnconfirmed
	case errors.Is(err, ErrExchangeBusy):
		return proto.ErrAgentRuntimeConflict
	default:
		return err
	}
}

// onAckLocked runs under the device gate. Runtime ACKs own only runtime
// isolation paths and leave configuration publication state untouched.
func (c *RuntimeController) onAckLocked(s *Session, id string, ack proto.RuntimeAck) (ok, changed bool) {
	if c.registry.session(s.Device.ID) != s || !ack.ValidForPlatform(s.Device.Agent.OS) {
		return false, false
	}
	rt := &s.runtime
	ok = rt.exchange.Complete(id, ack, func() error {
		if ack.Error != nil {
			return nil
		}
		ctx, cancel := context.WithTimeout(s.Ctx, 5*time.Second)
		defer cancel()
		if _, err := c.sessionDevice(ctx, s); err != nil {
			return err
		}
		if !slices.Equal(ack.IsolatedPaths, rt.isolatedPaths) {
			if err := c.db.RecordRuntime(ctx, s.Device.ID, ack.IsolatedPaths); err != nil {
				c.log.WarnContext(ctx, "device isolation paths were not saved", "device_id", s.Device.ID,
					"owner_user_id", s.Device.Owner, "conn_id", s.Epoch, "error", SafeErrorSummary(err))
				return err
			}
			rt.isolatedPaths = slices.Clone(ack.IsolatedPaths)
		}
		rt.snapshot = RuntimeSnapshot{Revision: id, State: *ack.State, DefaultLogDirectory: rt.snapshot.DefaultLogDirectory}
		return nil
	})
	return ok, ok && ack.Error == nil
}

// onLogFallbackLocked reports the effective INFO+ destination. The saved
// DEBUG setting remains available when the operator restores file logging.
func (c *RuntimeController) onLogFallbackLocked(s *Session) (ok, changed bool) {
	if s.Conn.Subprotocol() != proto.RuntimeStatusSubprotocol {
		return false, false
	}
	current := &s.runtime.snapshot
	if current.LogFallback {
		return true, false
	}
	current.State = proto.RuntimeState{Debug: current.State.Debug, LogOutput: "stdout"}
	current.Revision, current.LogFallback = rand.Text(), true
	return true, true
}
