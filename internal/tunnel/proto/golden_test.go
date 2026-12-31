package proto

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

type goldenKind struct {
	kind    Kind
	from    Side
	pattern Pattern
	id      bool
	maxSize int
	lane    Lane
	payload any
}

var goldenKinds = []goldenKind{
	{KindRegister, SideAgent, PatternCall, false, 2 << 20, LaneHandshake, (*Register)(nil)},
	{KindRegisterAck, SideHub, PatternReply, false, 64 << 10, LaneHandshake, (*RegisterAck)(nil)},
	{KindPing, SideHub, PatternEvent, false, 1 << 10, LaneInline, nil},
	{KindPong, SideAgent, PatternEvent, false, 1 << 10, LaneInline, nil},
	{KindToolCall, SideHub, PatternCall, true, 64 << 20, LaneNone, (*ToolCall)(nil)},
	{KindToolResult, SideAgent, PatternReply, true, 8 << 20, LaneInline, (*ToolResult)(nil)},
	{KindToolCancel, SideHub, PatternEvent, true, 1 << 10, LaneNone, nil},
	{KindJobStart, SideHub, PatternCall, true, 4<<20 + 64<<10, LaneNone, (*JobStart)(nil)},
	{KindJobProgress, SideAgent, PatternEvent, true, 300 << 10, LaneInline, (*JobProgress)(nil)},
	{KindJobResult, SideAgent, PatternEvent, true, 8 << 20, LaneGate, (*ToolResult)(nil)},
	{KindJobCancel, SideHub, PatternEvent, true, 1 << 10, LaneNone, nil},
	{KindJobResultAck, SideHub, PatternEvent, true, 1 << 10, LaneNone, nil},
	{KindConfigSet, SideHub, PatternCall, true, 1 << 20, LaneNone, (*ConfigPublish)(nil)},
	{KindConfigAck, SideAgent, PatternReply, true, 1 << 20, LaneGate, (*ConfigAck)(nil)},
	{KindRuntimeSet, SideHub, PatternCall, true, 32 << 10, LaneNone, (*RuntimeSet)(nil)},
	{KindRuntimeAck, SideAgent, PatternReply, true, 2 << 20, LaneGate, (*RuntimeAck)(nil)},
	{KindLogFallback, SideAgent, PatternEvent, false, 1 << 10, LaneGate, nil},
	{KindUpdateOffer, SideHub, PatternBarrier, false, 4 << 10, LaneNone, (*UpdateOffer)(nil)},
	{KindUpdatePrepared, SideAgent, PatternBarrier, false, 1 << 10, LaneGate, (*UpdateStep)(nil)},
	{KindUpdateReady, SideAgent, PatternBarrier, false, 1 << 10, LaneGate, (*UpdateStep)(nil)},
	{KindUpdateAborted, SideAgent, PatternBarrier, false, 4 << 10, LaneGate, (*UpdateAborted)(nil)},
	{KindUpdateDrain, SideHub, PatternBarrier, false, 1 << 10, LaneNone, (*UpdateStep)(nil)},
	{KindUpdateCommit, SideHub, PatternBarrier, false, 1 << 10, LaneNone, (*UpdateStep)(nil)},
	{KindUpdateReject, SideHub, PatternBarrier, false, 2 << 10, LaneNone, (*UpdateReject)(nil)},
}

func goldenFrame(t testing.TB, kind Kind) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "frames", string(kind)+".json"))
	testutil.NoError(t, err)
	var frame bytes.Buffer
	testutil.NoError(t, json.Compact(&frame, data))
	return frame.Bytes()
}

func TestGoldenFrames(t *testing.T) {
	if len(kindSpecs) != 24 || len(goldenKinds) != len(kindSpecs) {
		t.Fatalf("got %d kinds, %d golden cases, want 24 each", len(kindSpecs), len(goldenKinds))
	}
	for _, tc := range goldenKinds {
		t.Run(string(tc.kind), func(t *testing.T) {
			spec, ok := Spec(tc.kind)
			if !ok || spec.Kind != tc.kind || spec.From != tc.from || spec.Pattern != tc.pattern ||
				spec.MaxSize != tc.maxSize || spec.Lane != tc.lane ||
				(spec.IDMode == FieldRequired) != tc.id ||
				(spec.PayloadMode == FieldRequired) != (tc.payload != nil) {
				t.Fatalf("Spec(%q) = %+v", tc.kind, spec)
			}
			frame := goldenFrame(t, tc.kind)
			envelope, payload, err := Decode(frame, tc.from)
			testutil.NoError(t, err)
			if envelope.Type != tc.kind || (envelope.ID != "") != tc.id || reflect.TypeOf(payload) != reflect.TypeOf(tc.payload) {
				t.Fatalf("decoded %v id %q with payload %T", envelope.Type, envelope.ID, payload)
			}
			encoded, err := Encode(envelope.Type, envelope.ID, payload)
			testutil.NoError(t, err)
			testutil.Requiref(t, bytes.Equal(encoded, frame), "encoded frame differs from golden\ngot  %s\nwant %s", encoded, frame)
			other := SideHub
			if tc.from == SideHub {
				other = SideAgent
			}
			if _, _, err := Decode(frame, other); !errors.Is(err, ErrWrongDirection) {
				t.Fatalf("wrong direction = %v", err)
			}
		})
	}
}

func TestTraceOnlyExposesTwoIDs(t *testing.T) {
	for _, kind := range []Kind{KindToolCall, KindJobStart} {
		env, payload, err := Decode(goldenFrame(t, kind), SideHub)
		testutil.NoError(t, err)
		frame, err := Encode(kind, env.ID, payload)
		testutil.NoError(t, err)
		var wire struct {
			Payload struct {
				Trace map[string]json.RawMessage `json:"trace"`
			} `json:"payload"`
		}
		testutil.NoError(t, json.Unmarshal(frame, &wire))
		if trace := wire.Payload.Trace; len(trace) != 2 || trace["request_id"] == nil || trace["grant_id"] == nil {
			t.Fatalf("%v trace fields: %v", kind, trace)
		}
		for _, prohibited := range []string{"client_id", "user_sub", "token_epoch", "user_epoch"} {
			testutil.Requiref(t, !bytes.Contains(frame, []byte(prohibited)), "%v frame exposed %s", kind, prohibited)
		}
	}
}
