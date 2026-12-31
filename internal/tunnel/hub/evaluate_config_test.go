package hub

import (
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

func TestEvaluateConfig(t *testing.T) {
	current := proto.AgentConfigState{ManagedState: proto.ManagedOK, ConfigVersion: 1, ContentHash: "old"}
	desired := proto.AgentConfigState{ManagedState: proto.ManagedOK, ConfigVersion: 2, ContentHash: "new"}
	absent := proto.AgentConfigState{ManagedState: proto.ManagedAbsent, ContentHash: "startup"}
	reset := proto.AgentConfigState{ManagedState: proto.ManagedReset}
	differentHash := proto.AgentConfigState{ManagedState: proto.ManagedOK, ConfigVersion: 2, ContentHash: "different"}
	ignored := proto.AgentConfigState{ManagedState: proto.ManagedIgnored}
	hashes := map[int64]string{1: "old", 2: "new"}

	for _, tt := range []struct {
		name     string
		desired  int64
		applied  int64
		baseHash string
		report   proto.AgentConfigState
		inFlight bool
		attempt  ConfigAttempt
		want     ConfigVerdict
	}{
		{name: "reset overrides in flight", desired: 2, applied: 1, report: reset, inFlight: true,
			want: ConfigVerdict{Status: ConfigStatusDiverged}},
		{name: "reset is visible without desired", report: reset, want: ConfigVerdict{Status: ConfigStatusDiverged}},
		{name: "untargeted managed report", report: current, want: ConfigVerdict{Status: ConfigStatusDiverged}},
		{name: "no target or managed report", report: absent, want: ConfigVerdict{Status: ConfigStatusUnmanaged}},
		{name: "confirmed desired report overrides pending and rejection", desired: 2, applied: 2, report: desired, inFlight: true,
			attempt: ConfigAttempt{Version: 2, State: store.ConfigAttemptRejected}, want: ConfigVerdict{Status: ConfigStatusApplied}},
		{name: "effective desired report has no durable confirmation", desired: 2, applied: 1, report: desired,
			want: ConfigVerdict{Status: ConfigStatusUnconfirmed}},
		{name: "applied already recorded", desired: 2, applied: 2, report: desired, want: ConfigVerdict{Status: ConfigStatusApplied}},
		{name: "in flight", desired: 2, applied: 1, report: differentHash, inFlight: true, want: ConfigVerdict{Status: ConfigStatusPublishing}},
		{name: "first publication", desired: 2, report: absent, baseHash: "startup", want: ConfigVerdict{Status: ConfigStatusQueued, Deliver: true}},
		{name: "legacy target without a baseline", desired: 2, report: absent, want: ConfigVerdict{Status: ConfigStatusDiverged}},
		{name: "startup changed", desired: 2, report: absent, baseHash: "old", want: ConfigVerdict{Status: ConfigStatusDiverged}},
		{name: "previous attempt belongs to old target", desired: 2, applied: 1, report: current,
			attempt: ConfigAttempt{Version: 1, State: store.ConfigAttemptConflict}, want: ConfigVerdict{Status: ConfigStatusQueued, Deliver: true}},
		{name: "delivery sent without acknowledgement", desired: 2, applied: 1, report: current,
			attempt: ConfigAttempt{Version: 2, State: store.ConfigAttemptSent}, want: ConfigVerdict{Status: ConfigStatusUnconfirmed}},
		{name: "rejected with matching baseline", desired: 2, report: absent, baseHash: "startup",
			attempt: ConfigAttempt{Version: 2, State: store.ConfigAttemptRejected}, want: ConfigVerdict{Status: ConfigStatusRejected}},
		{name: "conflict with matching baseline", desired: 2, applied: 1, report: current,
			attempt: ConfigAttempt{Version: 2, State: store.ConfigAttemptConflict}, want: ConfigVerdict{Status: ConfigStatusConflict}},
		{name: "desired version with wrong hash", desired: 2, applied: 1, report: differentHash,
			want: ConfigVerdict{Status: ConfigStatusDiverged}},
		{name: "agent ignoring managed configuration", desired: 2, applied: 1, report: ignored,
			want: ConfigVerdict{Status: ConfigStatusDiverged}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := EvaluateConfig(ConfigFacts{Desired: tt.desired, Applied: tt.applied, Hash: hashes, DesiredBaseHash: tt.baseHash,
				Attempt: tt.attempt, Report: tt.report, InFlight: tt.inFlight})
			if got != tt.want {
				t.Errorf("EvaluateConfig() = %+v, want %+v", got, tt.want)
			}
		})
	}
}
