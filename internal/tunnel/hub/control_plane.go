package hub

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

// MetricsHooks reports aggregate events and values without device or user labels.
type MetricsHooks struct {
	OnConnect        func(outcome string)
	OnDisconnect     func(reason string)
	OnReconcile      func(kind, outcome string)
	OnReconcileRetry func(kind, reason string)
	OnHeartbeatRTT   func(time.Duration)
}

type Options struct {
	DB                  *store.Store
	Logger              *slog.Logger
	Redaction           config.RedactionConfig
	Metrics             MetricsHooks
	OnDeviceEvent       func(ownerUserID, deviceID, kind string)
	OnDeviceInvalidated func(deviceID string)
	OnConfigEvent       func(ownerUserID, deviceID, status string, revision int64)
	OnUpdateEvent       func(ownerUserID, deviceID string)
}

// All controllers share the same per-device gate and connection directory.
type deviceAccess struct {
	db         *store.Store
	registry   *Registry
	gates      *deviceLocker
	log        *slog.Logger
	redactor   *config.Redactor
	reconciler *Reconciler
}

func (a *deviceAccess) sessionDevice(ctx context.Context, s *Session) (store.Device, error) {
	row, err := a.db.DeviceWithActiveOwner(ctx, s.Device.ID)
	if err == nil && !s.matches(row) {
		return store.Device{}, store.ErrInvalid
	}
	return row, err
}

type planeServices struct {
	*deviceAccess
	catalog *DeviceCatalog
	config  *ConfigController
	runtime *RuntimeController
	updates *UpdateController
	jobs    *JobBridge
}

// ControlPlane owns the assembly and lifecycle of the tunnel services.
type ControlPlane struct {
	*planeServices
	server        *Server
	mu            sync.Mutex
	workers       sync.WaitGroup
	stopReconcile context.CancelFunc
	stopServer    context.CancelFunc
	closing       bool
	done          chan struct{}
}

func New(opts Options) (*ControlPlane, error) {
	if opts.DB == nil {
		return nil, errors.New("device store is required")
	}
	log := opts.Logger
	if log == nil {
		log = slog.Default()
	}
	redactor, err := config.NewRedactor(opts.Redaction)
	if err != nil {
		return nil, err
	}
	access := &deviceAccess{db: opts.DB, registry: newRegistry(), gates: new(deviceLocker), log: log, redactor: redactor}
	jobs := &JobBridge{registry: access.registry, gates: access.gates}
	services := &planeServices{
		deviceAccess: access, jobs: jobs,
		catalog: &DeviceCatalog{
			db: opts.DB, registry: access.registry, gates: access.gates, jobs: jobs,
			onEvent: opts.OnDeviceEvent, onInvalidated: opts.OnDeviceInvalidated,
		},
		config:  &ConfigController{deviceAccess: access, onEvent: opts.OnConfigEvent},
		runtime: &RuntimeController{deviceAccess: access},
		updates: &UpdateController{deviceAccess: access, onEvent: opts.OnUpdateEvent},
	}
	services.reconciler = newReconciler(access.registry, access.gates, services.config, services.updates, opts.Metrics)
	serverCtx, stopServer := context.WithCancel(context.Background())
	server := &Server{
		planeServices: services, ctx: serverCtx, onDeviceEvent: opts.OnDeviceEvent,
		metrics: opts.Metrics,
	}
	return &ControlPlane{planeServices: services, server: server, stopServer: stopServer, done: make(chan struct{})}, nil
}

func (p *ControlPlane) Handler() http.Handler              { return p.server.Handler() }
func (p *ControlPlane) Catalog() device.Catalog            { return p.catalog }
func (p *ControlPlane) Caller() device.Caller              { return p.catalog }
func (p *ControlPlane) DeviceAdmin() *DeviceCatalog        { return p.catalog }
func (p *ControlPlane) ConfigService() *ConfigController   { return p.config }
func (p *ControlPlane) RuntimeService() *RuntimeController { return p.runtime }
func (p *ControlPlane) UpdateService() *UpdateController   { return p.updates }
func (p *ControlPlane) JobBridge() *JobBridge              { return p.jobs }
func (p *ControlPlane) LiveSnapshot() map[string]LiveInfo  { return p.registry.LiveSnapshot() }
func (p *ControlPlane) AgentHeartbeatStats() []proto.HeartbeatStats {
	return p.registry.agentHeartbeatStats()
}
func (p *ControlPlane) OnlineCount() int { return p.registry.onlineCount() }

// RevokeUser reports cancellation writes for the captured remote executions.
// A successful write is not an acknowledgement that the host has stopped.
func (p *ControlPlane) RevokeUser(impact store.TokenRevocation) (sent, missed bool) {
	live := p.registry.fenceUser(impact.OwnerUserID)
	for _, s := range live {
		s.cancelPendingCalls()
	}
	ids := make(map[string][]string)
	for _, job := range impact.Jobs {
		if job.DeviceTokenHash == "" || job.Status != store.JobRunning && job.Status != store.JobOrphaned {
			continue
		}
		s := live[job.DeviceID]
		if s == nil || job.OwnerUserID != s.Device.Owner || !sameTokenHash(job.DeviceTokenHash, s.Device.TokenHash) {
			missed = true
			continue
		}
		ids[job.DeviceID] = append(ids[job.DeviceID], job.ID)
	}
	// Share one deadline across all devices, even if a writer or gate stalls.
	ctx, cancel := context.WithTimeout(context.Background(), proto.WriteTimeout)
	defer cancel()
	for id, s := range live {
		unlock, err := p.gates.Lock(ctx, id)
		written := false
		if err == nil {
			written = s.cancelKnownJobs(ctx, ids[id])
			unlock()
		}
		if len(ids[id]) > 0 {
			sent = sent || written
			missed = missed || !written
		}
		s.CancelWithReason(proto.CloseUserDisabled, nil)
	}
	return sent, missed
}

// Start begins reconciling connected devices.
func (p *ControlPlane) Start() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closing || p.stopReconcile != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	p.stopReconcile = cancel
	p.workers.Go(func() { p.reconciler.run(ctx) })
}

// Close stops reconciliation before disconnecting agents. Shutdown continues
// if a caller's deadline expires and subsequent calls can wait for completion.
func (p *ControlPlane) Close(ctx context.Context) error {
	p.mu.Lock()
	if !p.closing {
		p.closing = true
		if p.stopReconcile != nil {
			p.stopReconcile()
		}
		go func() {
			p.workers.Wait()
			p.registry.stop(p.stopServer)
			close(p.done)
		}()
	}
	p.mu.Unlock()
	select {
	case <-p.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
