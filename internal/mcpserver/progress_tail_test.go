package mcpserver

import (
	"context"
	"encoding/json"
	"log/slog"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/jobs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/oauth"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/storetest"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/hub"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

type progressTransport struct {
	mu      sync.Mutex
	record  device.DeviceRecord
	started chan string
}

func (p *progressTransport) IsOnline(id string) bool { return p.record.Info.ID == id }

func (p *progressTransport) StartJob(ctx context.Context, _ device.ResolvedTarget, _ string, _ int, prepare func(context.Context) (hub.JobStart, error), _ func(context.Context, hub.JobStartFailure) error) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	job, err := prepare(ctx)
	if err == nil {
		p.started <- job.ID
	}
	return err
}

func (p *progressTransport) CancelJob(ctx context.Context, _, _, _ string, prepare func(context.Context) (bool, error)) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, err := prepare(ctx)
	return err
}

func (p *progressTransport) WithJobDevice(ctx context.Context, id string, fn func(context.Context, device.Info, string, bool) error) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return fn(ctx, p.record.Info, p.record.TokenHash, p.IsOnline(id))
}

func TestMCPProgressRedactionSwitch(t *testing.T) {
	ctx := t.Context()
	db := storetest.Open(t)
	admin, err := db.BootstrapAdmin(ctx, store.User{Username: "admin", DisplayName: "Admin", PasswordHash: "fixture"})
	testutil.NoError(t, err)
	_, err = db.CreateDeviceOwned(ctx, "pc", "test host", admin.ID)
	testutil.NoError(t, err)
	row, err := db.DeviceOwned(ctx, "pc", admin.ID)
	testutil.NoError(t, err)
	actor := store.Actor{UserID: admin.ID, SessionHash: "session", SessionEpoch: admin.SessionEpoch}
	testutil.NoError(t, db.CreateConsoleSessionForEpoch(ctx, actor.SessionHash, actor.UserID, "password", actor.SessionEpoch, time.Hour))
	_, pat, err := db.CreateAccessToken(ctx, store.CreateAccessTokenInput{Name: "test", OwnerUserID: admin.ID, ExpectedUserEpoch: admin.TokenEpoch, DeviceScope: device.AllDevicesScope()})
	testutil.NoError(t, err)
	logger := slog.New(slog.DiscardHandler)
	info := device.Info{ID: "pc", OwnerUserID: admin.ID, Online: true}
	catalog := commandTestCatalog{record: device.DeviceRecord{Info: info, TokenHash: row.TokenHash, Epoch: 1}}
	transport := &progressTransport{record: catalog.record, started: make(chan string, 1)}
	service := jobs.NewService(db, transport, jobs.Config{Logger: logger})
	testutil.NoError(t, service.Start(ctx))
	t.Cleanup(func() { testutil.NoError(t, service.Close()) })
	tools := []device.Tool{{Name: "read_file", InputSchema: device.ObjectSchema(map[string]any{})}}
	handler, err := New("https://mcp.example.test", nil, oauth.NewPATOnly(db), db, catalog, &testRouter{}, tools, logger, nil, WithJobs(service))
	testutil.NoError(t, err)
	cs := newHTTPTestMCP(t, handler, pat, "2026-07-28")
	call := func(name string, args map[string]any) mcpJobViewEnvelope {
		t.Helper()
		result := callJob(t, cs, name, args)
		if result.IsError {
			t.Fatalf("%s failed: %s", name, structuredJobJSON(t, result))
		}
		var got mcpJobViewEnvelope
		testutil.NoError(t, json.Unmarshal(structuredJobJSON(t, result), &got))
		return got
	}
	poll := func(prev mcpJobViewEnvelope, since int64) mcpJobViewEnvelope {
		t.Helper()
		return call("get_job", map[string]any{
			"job_id": prev.Job.JobID, "since_seq": since, "stream_generation": prev.StreamGeneration, "include_result": false,
		})
	}
	for _, enable := range []bool{true, false} {
		submitted := call("submit_job", map[string]any{"tool": "read_file", "arguments": map[string]any{}})
		started := testutil.Receive(t, transport.started, 3*time.Second, "missing remote job start")
		testutil.Requiref(t, started == submitted.Job.JobID, "started job = %q, want %q", started, submitted.Job.JobID)
		service.JobProgress("pc", admin.ID, 1, submitted.Job.JobID, proto.JobProgress{Stream: "stdout", Chunk: "TOKEN=unsafe"})
		running := poll(submitted, 0)
		want := jobs.Event{Seq: running.LastSeq, Stream: "stdout", Chunk: "TOKEN=unsafe"}
		if running.Job.Status != store.JobRunning || submitted.StreamGeneration != running.StreamGeneration || running.EventsTruncated ||
			running.LastSeq == 0 || enable && !slices.Equal(running.Events, []jobs.Event{want}) || !enable && len(running.Events) != 0 {
			t.Fatalf("before enabling=%t: %+v", enable, running)
		}
		call("cancel_job", map[string]any{"job_id": running.Job.JobID})
		cfg, rev := db.GlobalOutputRedactionSnapshot()
		cfg.Enabled = enable
		_, err = db.SetOutputRedactionForActor(ctx, rev, cfg, actor)
		testutil.NoError(t, err)
		final := poll(running, running.LastSeq)
		if enable {
			want.Seq++
			want.Chunk = "TOKEN=[redacted]"
		}
		if final.Job.Status != store.JobCancelled || final.StreamGeneration == running.StreamGeneration || !final.EventsTruncated ||
			final.LastSeq != want.Seq || final.Redacted != enable || !slices.Equal(final.Events, []jobs.Event{want}) {
			t.Errorf("after enabling=%t: %+v", enable, final)
		}
		if next := poll(final, final.LastSeq); next.StreamGeneration != final.StreamGeneration || next.LastSeq != final.LastSeq || next.EventsTruncated || len(next.Events) != 0 {
			t.Errorf("repeated after enabling=%t: %+v", enable, next)
		}
	}
}

func TestMCPRedactedProgressCompletion(t *testing.T) {
	ctx := t.Context()
	db := storetest.Open(t)
	admin, err := db.BootstrapAdmin(ctx, store.User{Username: "admin", DisplayName: "Admin", PasswordHash: "fixture"})
	testutil.NoError(t, err)
	actor := store.Actor{UserID: admin.ID, SessionHash: "session", SessionEpoch: admin.SessionEpoch}
	testutil.NoError(t, db.CreateConsoleSessionForEpoch(ctx, actor.SessionHash, actor.UserID, "password", actor.SessionEpoch, time.Hour))
	cfg, rev := db.GlobalOutputRedactionSnapshot()
	cfg.Enabled = true
	cfg.Rules = []config.OutputRule{{Pattern: `start\nsecret`, Exceptions: []string{}}}
	_, err = db.SetOutputRedactionForActor(ctx, rev, cfg, actor)
	testutil.NoError(t, err)

	service := &fakeJobs{maxBytes: 1024}
	router := &testRouter{}
	identity := oauth.Identity{UserID: admin.ID, UserEpoch: admin.TokenEpoch, ClientID: "test", GrantID: "grant"}
	handler, err := New("https://mcp.example.test", nil, testAuthenticator{identity}, db, router, router, nil, slog.New(slog.DiscardHandler), nil, WithJobs(service))
	testutil.NoError(t, err)
	cs := newHTTPTestMCP(t, handler, "test-bearer", "2026-07-28")
	poll := func(t *testing.T, since int64, generation string) mcpJobViewEnvelope {
		t.Helper()
		res := callJob(t, cs, "get_job", map[string]any{
			"job_id": "job_1", "since_seq": since, "stream_generation": generation, "include_result": false,
		})
		var got mcpJobViewEnvelope
		testutil.NoError(t, json.Unmarshal(structuredJobJSON(t, res), &got))
		if res.IsError || got.Job.Status != service.view.Job.Status || got.StreamGeneration != "gen" {
			t.Fatalf("get_job changed status or generation: %+v", got)
		}
		return got
	}

	t.Run("only a tail", func(t *testing.T) {
		service.view = jobs.View{
			Job:    store.Job{ID: "job_1", DeviceID: "pc", Status: store.JobRunning, StartedAt: new(time.Now())},
			Events: []jobs.Event{{Seq: 10, Stream: "stdout", Chunk: "done"}}, LastSeq: 10, StreamGeneration: "gen",
		}
		first := poll(t, 0, "gen")
		if len(first.Events) != 0 || first.LastSeq != 10 || first.EventsTruncated || first.Redacted {
			t.Fatalf("running progress: %+v", first)
		}
		service.view.Job.Status = store.JobSucceeded
		final := poll(t, first.LastSeq, first.StreamGeneration)
		if !slices.Equal(final.Events, []jobs.Event{{Seq: 11, Stream: "stdout", Chunk: "done"}}) || final.LastSeq != 11 || final.EventsTruncated || final.Redacted {
			t.Fatalf("missing final tail: %+v", final)
		}
		if got := poll(t, final.LastSeq, final.StreamGeneration); len(got.Events) != 0 || got.LastSeq != final.LastSeq || got.EventsTruncated || got.Redacted {
			t.Fatalf("replayed final tail: %+v", got)
		}
	})

	t.Run("interleaved streams", func(t *testing.T) {
		service.view = jobs.View{
			Job: store.Job{ID: "job_1", DeviceID: "pc", Status: store.JobRunning, StartedAt: new(time.Now())},
			Events: []jobs.Event{
				{Seq: 1, Stream: "stderr", Chunk: "warn 13800"},
				{Seq: 3, Stream: "status", Chunk: "ready\nwaiting"},
				{Seq: 6, Stream: "stderr", Chunk: "138000"},
				{Seq: 9, Stream: "stdout", Chunk: "line1\ntail"},
			},
			LastSeq: 9, StreamGeneration: "gen",
		}
		first := poll(t, 0, "gen")
		lines := []jobs.Event{{Seq: 3, Stream: "status", Chunk: "ready\n"}, {Seq: 9, Stream: "stdout", Chunk: "line1\n"}}
		if !slices.Equal(first.Events, lines) || first.LastSeq != 9 || first.Redacted || first.EventsTruncated {
			t.Fatalf("running progress: %+v", first)
		}
		service.view.Job.Status = store.JobFailed
		tails := []jobs.Event{
			{Seq: 10, Stream: "status", Chunk: "waiting"},
			{Seq: 11, Stream: "stderr", Chunk: "warn [redacted]"},
			{Seq: 12, Stream: "stdout", Chunk: "tail"},
		}
		final := poll(t, first.LastSeq, first.StreamGeneration)
		if !slices.Equal(final.Events, tails) || final.LastSeq != 12 || !final.Redacted || final.EventsTruncated {
			t.Fatalf("terminal suffix: %+v", final)
		}
		if got := poll(t, 11, "gen"); !slices.Equal(got.Events, tails[2:]) || got.LastSeq != 12 || got.Redacted || got.EventsTruncated {
			t.Fatalf("skipped replacement affected suffix: %+v", got)
		}
		for _, cursor := range []jobs.ProgressCursor{{Seq: 13, Generation: "gen"}, {Seq: 12, Generation: "old"}} {
			got := poll(t, cursor.Seq, cursor.Generation)
			if !slices.Equal(got.Events, slices.Concat(lines, tails)) || got.LastSeq != 12 || !got.Redacted || !got.EventsTruncated {
				t.Fatalf("bad cursor %v did not replay all visible progress: %+v", cursor, got)
			}
		}
	})

	t.Run("multiline replacement and lost prefix", func(t *testing.T) {
		service.view = jobs.View{
			Job: store.Job{ID: "job_1", DeviceID: "pc", Status: store.JobSucceeded},
			Events: []jobs.Event{
				{Seq: 2, Stream: "stdout", Chunk: "start\nsec"},
				{Seq: 5, Stream: "stderr", Chunk: "done"},
				{Seq: 7, Stream: "stdout", Chunk: "ret"},
			},
			LastSeq: 7, StreamGeneration: "gen",
		}
		got := poll(t, 7, "gen")
		if !slices.Equal(got.Events, []jobs.Event{{Seq: 8, Stream: "stderr", Chunk: "done"}}) || got.LastSeq != 8 || !got.EventsTruncated || got.Redacted {
			t.Fatalf("multiline stream exposed or counted: %+v", got)
		}
		service.view.EventsTruncated = true
		if got := poll(t, 7, "gen"); len(got.Events) != 0 || got.LastSeq != 7 || !got.EventsTruncated || got.Redacted {
			t.Fatalf("untrusted stream prefix: %+v", got)
		}
	})
}
