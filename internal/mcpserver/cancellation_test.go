package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/oauth"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/storetest"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/prometheus/client_golang/prometheus"
)

func TestAmbiguousCancellationIsSafeAndObservable(t *testing.T) {
	var logs bytes.Buffer
	registry := prometheus.NewRegistry()
	metrics := NewToolMetrics(registry)
	s := &server{log: slog.New(slog.NewJSONHandler(&logs, nil)), metrics: metrics}
	id, err := jsonrpc.MakeID("private-request-id")
	testutil.NoError(t, err)
	a := &requestState{identity: oauth.Identity{GrantID: "private-grant"}}
	b := &requestState{identity: oauth.Identity{GrantID: "private-grant"}}
	ctxA, cancelA := context.WithCancel(context.Background())
	defer cancelA()
	ctxB, cancelB := context.WithCancel(context.Background())
	defer cancelB()
	entryA := a.attach(&s.calls, id, cancelA)
	entryB := b.attach(&s.calls, id, cancelB)
	notice := &requestState{identity: a.identity, cancelID: id}
	ctx := context.Background()
	request := httptest.NewRequest(http.MethodPost, "/mcp", nil).WithContext(ctx)
	accept := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusAccepted) })
	s.serveProtocol(accept, httptest.NewRecorder(), request, notice)
	testutil.Require(t, ctxA.Err() == nil && ctxB.Err() == nil, "ambiguous cancellation affected an active call")
	families, err := registry.Gather()
	testutil.NoError(t, err)
	observed := false
	for _, family := range families {
		if family.GetName() == "remote_mcp_mcp_cancellations_ambiguous_total" && len(family.Metric) == 1 && family.Metric[0].GetCounter().GetValue() == 1 {
			observed = true
		}
	}
	testutil.Require(t, observed, "missing ambiguous cancellation metric")
	if !strings.Contains(logs.String(), `"event":"cancel_ambiguous"`) || strings.Contains(logs.String(), "private-") {
		t.Fatalf("ambiguous cancellation log is missing or contains sensitive data: %s", &logs)
	}
	b.detach(&s.calls, id, entryB)
	flushed := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		testutil.NoError(t, http.NewResponseController(w).Flush())
		w.WriteHeader(http.StatusAccepted)
	})
	s.serveProtocol(flushed, httptest.NewRecorder(), request, notice)
	testutil.Require(t, ctxA.Err() == nil, "a 202 after a flushed 200 cancelled an active call")
	s.serveProtocol(accept, httptest.NewRecorder(), request, notice)
	testutil.Require(t, ctxA.Err() != nil && ctxB.Err() == nil, "unambiguous cancellation did not affect exactly the remaining call")
	a.detach(&s.calls, id, entryA)

	// A call in a legacy batch is already ambiguous before its handler starts.
	queued := &requestState{identity: a.identity}
	s.observeCalls(queued, []byte(`[{"jsonrpc":"2.0","method":"tools/call","id":"private-request-id","params":{}}]`))
	active := &requestState{identity: a.identity}
	activeCtx, stopActive := context.WithCancel(context.Background())
	defer stopActive()
	activeEntry := active.attach(&s.calls, id, stopActive)
	testutil.Require(t, s.calls.cancel(a.identity.GrantID, id) && activeCtx.Err() == nil, "queued batch call was omitted from ambiguity detection")
	queued.close(&s.calls)
	active.detach(&s.calls, id, activeEntry)

	// A legacy batch can contain repeated IDs in one HTTP request.
	batch := &requestState{identity: a.identity}
	c1, stop1 := context.WithCancel(context.Background())
	defer stop1()
	c2, stop2 := context.WithCancel(context.Background())
	defer stop2()
	batch.attach(&s.calls, id, stop1)
	batch.attach(&s.calls, id, stop2)
	testutil.Require(t, s.calls.cancel(a.identity.GrantID, id) && c1.Err() == nil && c2.Err() == nil, "duplicate batch IDs must remain ambiguous")
	batch.close(&s.calls)
}

func TestObserveBatchRequiresCompleteJSONAndPreservesIntegerIDs(t *testing.T) {
	s := &server{}
	state := &requestState{identity: oauth.Identity{GrantID: "grant"}}
	defer state.close(&s.calls)
	call := `{"jsonrpc":"2.0","method":"tools/call","id":9007199254740993,"params":{},"Method":"tools/list","ID":1}`
	s.observeCalls(state, []byte("["+call+"] {}"))
	s.observeCalls(state, []byte("["+call+","))
	testutil.Require(t, len(state.entries) == 0, "invalid batch registered an ID before validation finished")
	s.observeCalls(state, []byte(" \n["+call+","+call+"]\t"))
	id, err := jsonrpc.MakeID(json.Number("9007199254740993"))
	testutil.NoError(t, err)
	if len(state.entries[id]) != 2 || len(state.entries) != 1 {
		t.Fatalf("expected two exact integer IDs, got %v", state.entries)
	}
}

func TestCancellationIDUsesValidatedExactParameters(t *testing.T) {
	for _, test := range []struct {
		raw  string
		want any
	}{
		{`{"jsonrpc":"2.0","method":"notifications\u002fcancelled","params":{"requestId":9007199254740993}}`, int64(9007199254740993)},
		{`{"jsonrpc":"2.0","method":"notifications\/cancelled","params":{"requestId":"string-id","reason":null,"_meta":{"extra":true}}}`, "string-id"},
		{`{"jsonrpc":"2.0","method":"notifications/cancelled","id":null,"params":{"requestId":0}}`, int64(0)},
	} {
		if id := cancellationID([]byte(test.raw)); id.Raw() != test.want {
			t.Errorf("cancellationID(%s) = %v, want %v", test.raw, id.Raw(), test.want)
		}
		message, err := jsonrpc.DecodeMessage([]byte(test.raw))
		if req, ok := message.(*jsonrpc.Request); err != nil || !ok || req.ID.IsValid() || req.Method != "notifications/cancelled" {
			t.Errorf("SDK did not decode %s as a cancellation notification: %v, %v", test.raw, message, err)
		}
	}
	for _, raw := range []string{
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1,"requestId":2}}`,
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"RequestId":1}}`,
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1,"Request\u0049d":2}}`,
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1},"Params":{"requestId":2}}`,
		`{"jsonrpc":"2.0","method":"notifications/cancelled","Method":"notifications/cancelled","params":{"requestId":1}}`,
		`{"jsonrpc":"2.0","method":"notifications/cancelled","id":null,"ID":null,"params":{"requestId":1}}`,
		`{"jsonrpc":"2.0","method":"notifications/cancelled","id":1,"params":{"requestId":1}}`,
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1,"reason":"first","Reason":"second"}}`,
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1,"reason":123}}`,
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1.5}}`,
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":9223372036854775808}}`,
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1,"_meta":[]}}`,
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1,"_meta":{},"_Meta":{}}}`,
		`{"jsonrpc":"1.0","method":"notifications/cancelled","params":{"requestId":1}}`,
	} {
		if cancellationID([]byte(raw)).IsValid() {
			t.Errorf("invalid cancellation accepted: %s", raw)
		}
	}
}

func TestCompletedToolResultSurvivesCancellation(t *testing.T) {
	db := storetest.Open(t)
	var logs bytes.Buffer
	ctxHTTP, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx := context.WithValue(context.Background(), requestStateKey{}, &requestState{httpContext: ctxHTTP})
	s := &server{db: db, router: &testRouter{}, log: slog.New(slog.NewJSONHandler(&logs, nil)), tools: map[string]toolRegistration{"hold": {}}}
	exitCode := 0
	want, summary := toolResultWithSummary(device.Result{
		Value: map[string]any{"result": "completed"},
		Meta:  &device.ResultMeta{ExitCode: &exitCode, Truncated: true},
	}, "")
	next := func(ctx context.Context, _ string, _ mcp.Request) (mcp.Result, error) {
		ctx.Value(toolRouteKey{}).(*toolRoute).summary.Store(&summary)
		cancel()
		<-ctx.Done()
		return want, nil
	}
	got, err := s.toolMiddleware(next)(ctx, "tools/call", &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: "hold", Arguments: json.RawMessage(`{}`)}})
	testutil.Requiref(t, err == nil && got == want, "completed result overwritten by cancellation: %v, %v", got, err)
	for _, expected := range []string{`"outcome":"ok"`, `"exit_code":0`, `"truncated":true`} {
		if !strings.Contains(logs.String(), expected) {
			t.Errorf("completed result audit missing %s: %s", expected, &logs)
		}
	}
}
