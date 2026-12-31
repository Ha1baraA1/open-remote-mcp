//go:build linux && !android

package hub

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/authlimit"
	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/console"
	"github.com/Ha1baraA1/open-remote-mcp/internal/console/eventstream"
	"github.com/Ha1baraA1/open-remote-mcp/internal/executor"
	"github.com/Ha1baraA1/open-remote-mcp/internal/jobs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/mcpserver"
	"github.com/Ha1baraA1/open-remote-mcp/internal/oauth"
	"github.com/Ha1baraA1/open-remote-mcp/internal/oidc"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/telemetry"
	"github.com/Ha1baraA1/open-remote-mcp/internal/terminal"
	"github.com/Ha1baraA1/open-remote-mcp/internal/toolpolicy"
	tunnelhub "github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/hub"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

// Run serves the Hub with the loaded production configuration.
func Run(ctx context.Context, c *config.HubConfig, assets fs.FS, log *slog.Logger, debugLogs *slog.LevelVar) error {
	return run(ctx, c, assets, log, debugLogs, net.Listen)
}

func run(ctx context.Context, c *config.HubConfig, assets fs.FS,
	log *slog.Logger, debugLogs *slog.LevelVar, listen func(network, address string) (net.Listener, error)) (runErr error) {
	ctx, cancelRun := context.WithCancelCause(ctx)
	defer cancelRun(nil)
	startedAt := time.Now().UTC()
	secrets, err := loadStartupSecrets(c)
	if err != nil {
		return err
	}
	defer clear(secrets.sessionKey)
	if log == nil {
		log = slog.Default()
	}
	log = slog.New(telemetry.NewTraceHandler(log.Handler()))
	tracer, err := telemetry.New(ctx, c.Telemetry.ServiceName, c.Telemetry.OTLPEndpoint)
	if err != nil {
		return err
	}
	jobCtx, cancelJobs := context.WithCancel(tracer.Context(context.WithoutCancel(ctx)))
	defer cancelJobs()
	life := hubLifecycle{tracer: tracer, log: log}
	var lease *hubLeaseGuard
	var stopControlOnLeaseLoss func() bool
	defer func() {
		life.shutdown()
		if lease == nil {
			return
		}
		if life.drainIncomplete && lease.lost.Err() == nil {
			// Hold the database lock until exit while work may still be running.
			lease.reject(errHubDrainIncomplete)
			runErr = errors.Join(runErr, errHubDrainIncomplete)
			return
		}
		lease.close(log)
		if stopControlOnLeaseLoss != nil {
			stopControlOnLeaseLoss()
		}
		if err := context.Cause(lease.lost); err != nil {
			runErr = err
		}
	}()

	verifier, err := agentrelease.NewVerifier(c.AgentReleaseVerifyKeys)
	if err != nil {
		return fmt.Errorf("agent release verification keys: %w", err)
	}
	releases, err := agentrelease.NewSource(agentrelease.ResolveSourceURL(c.AgentReleaseBaseURL), agentrelease.SourceOptions{
		ExpectedTunnelProto: proto.Version, Verifier: verifier,
	})
	if err != nil {
		return fmt.Errorf("agent_release_base_url: %w", err)
	}
	db, err := openStore(ctx, c.ConsoleAuth.Mode)
	if err != nil {
		return err
	}
	life.db = db
	lease, err = acquireHubLease(ctx, db, func(err error) {
		cancelJobs()
		cancelRun(err)
	})
	if err != nil {
		return err
	}
	if err := db.VerifyAndUpgradeSecrets(ctx, secrets.box); err != nil {
		return err
	}
	if err := bootstrapAdminFromEnv(ctx, db, c.ConsoleAuth.Mode); err != nil {
		return err
	}
	if err := db.InitializeExecutionRetention(ctx, store.ExecutionRetention{
		RetentionDays:   c.Jobs.RetentionDays,
		MaxRetainedJobs: c.Jobs.MaxRetainedJobs,
	}); err != nil {
		return store.SanitizeDBError("initialize execution retention", err)
	}
	if err := db.InitializeApprovals(ctx, c.Jobs.DefaultApprovalTTLSeconds, db.RetentionTTL()); err != nil {
		return store.SanitizeDBError("initialize approvals", err)
	}

	metrics := newHubMetrics(db)
	life.metrics = metrics
	events := eventstream.NewBroker(metrics.eventHooks())
	life.events = events
	passwordLimiter := authlimit.NewPasswordLimiter()
	passwordLimiter.SetOnReject(func(dimension string) { metrics.rateLimited("password", dimension) })
	consoleLimits := console.NewOIDCLimiters(metrics.rateLimited)
	oidcTestLimiter := oidc.NewTestLimiter(func(dimension string) { metrics.rateLimited("oidc_test", dimension) })
	origins := []string{c.PublicURL, c.ConsoleOrigin}
	providers := oidc.NewServiceWithLimiter(db, secrets.box, c.AllowPrivateOIDCEndpoints, oidc.ProtectedEndpoints{
		Origins: origins,
	}, oidcTestLimiter)
	approvalClient, protectApprovalListeners := oidc.NewApprovalClient(origins)

	var auth *oauth.Server
	if c.MCPAuthMode == config.MCPAuthModeOAuthAndPAT {
		auth, err = newOAuth(ctx, c, db, secrets.oauth, passwordLimiter, metrics.rateLimited, log)
		if err != nil {
			return err
		}
		auth.SetOIDCService(providers)
	}
	approvalEvents := &approvalNotifications{wake: make(chan struct{}, 1)}
	reviewRedactor, err := config.NewReviewRedactor(c.Redaction)
	if err != nil {
		return err
	}
	human := toolpolicy.NewHumanQueueWithRedactor(reviewRedactor, func(owner string, _ int, delta int) {
		approvalEvents.enqueue(owner, delta)
	})
	life.approvals = human
	metrics.pendingSync = human.PendingCount
	control, err := tunnelhub.New(tunnelhub.Options{
		DB: db, Logger: log, Redaction: c.Redaction, Metrics: metrics.tunnelHooks(),
		OnDeviceEvent:       events.DeviceChanged,
		OnDeviceInvalidated: human.CancelDevice,
		OnConfigEvent:       events.ConfigChanged,
		OnUpdateEvent:       events.DeviceUpdated,
	})
	if err != nil {
		return err
	}
	life.control = control
	stopControlOnLeaseLoss = context.AfterFunc(lease.lost, func() {
		// Close starts shutting down the control plane before waiting.
		_ = control.Close(lease.lost)
	})
	metrics.onlineCount = control.OnlineCount
	metrics.agentHeartbeatStats = control.AgentHeartbeatStats
	review := toolpolicy.NewReviewFunc(db, reviewRedactor, approvalClient)
	router := toolpolicy.NewRouter(db, control.Caller(), human, review)
	jobService := jobs.NewService(db, control.JobBridge(), jobs.Config{
		Review:                review,
		ReviewRedactor:        reviewRedactor,
		QueuedTimeout:         time.Duration(c.Jobs.QueuedTimeoutSeconds) * time.Second,
		OrphanGrace:           time.Duration(c.Jobs.OrphanGraceSeconds) * time.Second,
		RetentionTTL:          db.RetentionTTL(),
		RetentionPolicy:       func() (time.Duration, int) { return db.RetentionTTL(), db.MaxRetainedJobs() },
		DefaultTimeoutSeconds: c.Jobs.DefaultTimeoutSeconds,
		MaxTimeoutSeconds:     c.Jobs.MaxTimeoutSeconds,
		MaxArgsBytes:          c.Jobs.MaxArgsBytes,
		MaxRetainedJobs:       db.MaxRetainedJobs(),
		MaxJobsPerDevice:      c.Jobs.MaxJobsPerDevice,
		Logger:                log,
		Observer:              metrics.jobObserver,
		OnResultPersistError:  metrics.jobPersistErrors.Inc,
		OnActiveJobs:          metrics.activeJobs,
		OnJobEvent: func(ev jobs.JobEvent) {
			if ev.Resync {
				events.ResyncAll()
				return
			}
			events.JobChanged(ev.OwnerUserID, ev.JobID, string(ev.Status), ev.LastSeq, ev.ProgressOnly)
			if ev.ApprovalChanged {
				approvalEvents.enqueue(ev.OwnerUserID, ev.PendingDelta)
			}
		},
	})
	life.jobs = jobService
	control.JobBridge().SetJobHandler(jobService)
	approvals := toolpolicy.NewApprovalHub(human, jobService)

	var bearer mcpserver.Authenticator
	history, drainHistory := mcpserver.StartDynamicCallHistory(db.InsertToolCall, db.RetentionTTL, metrics.toolMetrics, log)
	life.drainHistory = drainHistory
	options := []mcpserver.Option{
		mcpserver.WithJobs(jobService), mcpserver.WithReviewRedactor(reviewRedactor), history,
		mcpserver.WithRecentActivity(control.RecentActivity),
	}
	oauthMux := http.NewServeMux()
	if auth == nil {
		bearer = oauth.NewPATOnly(db)
		options = append(options, mcpserver.WithPATOnly())
	} else {
		bearer = auth
		auth.Routes(oauthMux)
		auth.SetGrantRevokeHandler(func(ctx context.Context, event oauth.GrantRevokeEvent) {
			human.CancelGrant(event.GrantID)
			if err := invalidateJobs(ctx, jobService, event.GrantID); err != nil {
				jobService.Wake()
				log.ErrorContext(ctx, "job invalidation failed",
					"event", "audit", "audit_type", "oauth.revoke", "outcome", "error",
					"user_id", event.UserID, "owner_user_id", event.UserID, "grant_id", event.GrantID,
					"client_id", event.ClientID, "auth_type", "oauth", "error_code", "job_invalidation_deferred")
				events.ResyncUser(event.UserID)
			}
			events.GrantRevoked(event.UserID, event.GrantID, event.Reason)
		})
	}
	tools := append(executor.Tools(), terminal.Tools()...)
	mcp, err := mcpserver.New(c.PublicURL, c.AllowedOrigins, bearer, db, control.Catalog(), router, tools, log, metrics.toolMetrics, options...)
	if err != nil {
		return err
	}
	consoleConfig := console.Config{
		Origin: c.ConsoleOrigin, PublicURL: c.PublicURL, AgentURL: c.AgentWSURL,
		Assets: assets, DebugLogs: debugLogs, AgentReleases: releases, Metrics: metrics.registry,
		StartedAt: startedAt, Events: events, PasswordLimiter: passwordLimiter, OIDCLimiters: consoleLimits,
		AuthMode: c.ConsoleAuth.Mode, SessionKey: secrets.sessionKey, OIDC: providers,
		OAuthEnabled: auth != nil, TrustedProxyCIDRs: c.TrustedProxyCIDRs, Redaction: c.Redaction,
	}
	if builtin := c.ConsoleAuth.Builtin; builtin != nil {
		consoleConfig.SessionTTL = time.Duration(builtin.SessionTTLMinutes) * time.Minute
		consoleConfig.SessionIdleTimeout = time.Duration(builtin.SessionIdleMinutes) * time.Minute
	}
	if proxy := c.ConsoleAuth.ProxyHeader; proxy != nil {
		consoleConfig.ProxyHeader = proxy.Header
		consoleConfig.ProxySSEMaxAge = time.Duration(proxy.SSEMaxAgeMinutes) * time.Minute
	}
	consoleServer, err := console.New(consoleConfig, db, console.Services{
		Devices: control.DeviceAdmin(), Configs: control.ConfigService(), Runtime: control.RuntimeService(),
		Updates: control.UpdateService(), RevokeUser: control.RevokeUser,
		Approvals: approvals, ApprovalClient: approvalClient, ReviewRedactor: reviewRedactor,
		HumanApprovals: human, Jobs: jobService,
	}, log)
	if err != nil {
		return err
	}
	admin := adminHandler(adminDeps{
		DB: db, Approvals: human, Jobs: jobService, PATClearer: consoleServer, Events: events, Ready: &metrics.ready,
		ObserveDBPing: metrics.observeDBPing,
		Metrics:       promhttp.HandlerFor(metrics.registry, promhttp.HandlerOpts{}), Token: secrets.adminToken, Log: log,
	})
	publicMux := http.NewServeMux()
	publicMux.Handle("/", fixedDeadlines(15*time.Second, 30*time.Second, tracedRequests(tracer, "oauth.http", oauthMux)))
	publicMux.Handle("/mcp", tracer.Handler(mcp))
	listeners := newListeners(c.Listen, metrics, publicMux, tracedRequests(tracer, "agent.connect", control.Handler()),
		tracer.ContextHandler(admin), tracedRequests(tracer, "console.http", consoleServer))
	lease.protect(listeners)

	err = db.Cleanup(ctx)
	metrics.observeCleanup(err)
	if err != nil {
		return store.SanitizeDBError("initial database cleanup", err)
	}
	paused, err := db.Paused(ctx)
	if err != nil {
		return store.SanitizeDBError("read initial pause state", err)
	}
	metrics.setPaused(paused)

	if err := jobService.Recover(tracer.Context(ctx)); err != nil {
		return store.SanitizeDBError("initial job recovery", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := listeners.bind(listen); err != nil {
		return err
	}
	life.listeners = listeners
	addresses := listeners.actualAddresses()
	providers.SetProtectedListeners(addresses)
	protectApprovalListeners(addresses)
	if err := ctx.Err(); err != nil {
		return err
	}
	// Dispatch only after all listeners have bound. Its context stays alive
	// through the HTTP and tunnel drain during normal shutdown.
	if err := jobService.Start(jobCtx); err != nil {
		return store.SanitizeDBError("start job dispatcher", err)
	}
	life.stopApprovalEvents = approvalEvents.start(jobCtx, func(ctx context.Context, owner string, delta int) {
		countCtx, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		asyncPending, err := db.PendingJobCountOwned(countCtx, owner)
		if err != nil {
			events.ResyncUser(owner)
			return
		}
		events.ApprovalChanged(owner, human.PendingCountForUser(owner)+asyncPending, delta)
	}, events.ResyncAll)
	control.Start()
	errs := listeners.serve()
	life.stopCleanup = startCleanup(ctx, db, metrics, log)
	metrics.ready.Store(true)
	for _, listener := range listeners {
		log.InfoContext(ctx, "listener ready", "listener", listener.name, "address", listener.listener.Addr().String())
	}
	select {
	case <-ctx.Done():
		return nil
	case err := <-errs:
		return err
	}
}
