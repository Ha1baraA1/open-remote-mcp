package device_test

import (
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
)

func TestEvaluateEffective(t *testing.T) {
	for _, tc := range []struct {
		name             string
		global, override string
		localDeny        bool
		localAsk         bool
		want             device.PolicyDecision
		wantEligible     bool
	}{
		{name: "global deny wins", global: "deny", override: "allow", localDeny: true, localAsk: true,
			want: device.PolicyDecision{Mode: device.ModeDeny, Source: device.SourceHubGlobal, HubMode: device.ModeDeny, AgentLocalAsk: true, DenyReason: "policy_deny"}},
		{name: "local deny wins over override", global: "allow", override: "deny", localDeny: true, localAsk: true,
			want: device.PolicyDecision{Mode: device.ModeDeny, Source: device.SourceAgentLocal, HubMode: device.ModeDeny, DenyReason: "agent_disabled"}},
		{name: "device deny wins over local ask", override: "deny", localAsk: true,
			want: device.PolicyDecision{Mode: device.ModeDeny, Source: device.SourceHubDevice, HubMode: device.ModeDeny, AgentLocalAsk: true, DenyReason: "policy_deny"}},
		{name: "local ask promotes hub allow", global: "allow", override: "allow", localAsk: true,
			want: device.PolicyDecision{Mode: device.ModeAsk, Source: device.SourceAgentLocal, HubMode: device.ModeAllow, AgentLocalAsk: true}},
		{name: "local ask survives hub ask", global: "ask", override: "ask", localAsk: true,
			want: device.PolicyDecision{Mode: device.ModeAsk, Source: device.SourceHubDevice, HubMode: device.ModeAsk, AgentLocalAsk: true}},
		{name: "global ask stays human", global: "ask",
			want: device.PolicyDecision{Mode: device.ModeAsk, Source: device.SourceHubGlobal, HubMode: device.ModeAsk}},
		{name: "device ask stays human", global: "auto", override: "ask",
			want: device.PolicyDecision{Mode: device.ModeAsk, Source: device.SourceHubDevice, HubMode: device.ModeAsk}},
		{name: "global auto", global: "auto",
			want: device.PolicyDecision{Mode: device.ModeAuto, Source: device.SourceHubGlobal, HubMode: device.ModeAuto}, wantEligible: true},
		{name: "device auto", global: "ask", override: "auto",
			want: device.PolicyDecision{Mode: device.ModeAuto, Source: device.SourceHubDevice, HubMode: device.ModeAuto}, wantEligible: true},
		{name: "local ask forces human", global: "auto", localAsk: true,
			want: device.PolicyDecision{Mode: device.ModeAsk, Source: device.SourceAgentLocal, HubMode: device.ModeAuto, AgentLocalAsk: true}},
		{name: "default allow",
			want: device.PolicyDecision{Mode: device.ModeAllow, Source: device.SourceHubGlobal, HubMode: device.ModeAllow}},
		{name: "device allow overrides global ask", global: "ask", override: "allow",
			want: device.PolicyDecision{Mode: device.ModeAllow, Source: device.SourceHubDevice, HubMode: device.ModeAllow}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := device.EvaluateEffective("read_file", tc.global, tc.override, tc.localDeny, tc.localAsk)
			if got != tc.want || got.AutoReviewEligible("read_file") != tc.wantEligible {
				t.Fatalf("decision = %+v, eligible = %v, want %+v, eligible = %v", got, got.AutoReviewEligible("read_file"), tc.want, tc.wantEligible)
			}
		})
	}
	// Host capabilities ignore global mode and default to ModeAsk.
	capDefault := device.EvaluateEffective("cap.k3s_logs", "allow", "", false, false)
	if capDefault != (device.PolicyDecision{Mode: device.ModeAsk, Source: device.SourceHubDevice, HubMode: device.ModeAsk}) {
		t.Fatalf("capability default decision = %+v, want ModeAsk/SourceHubDevice", capDefault)
	}
	capIgnoreGlobalDeny := device.EvaluateEffective("cap.k3s_logs", "deny", "allow", false, false)
	if capIgnoreGlobalDeny != (device.PolicyDecision{Mode: device.ModeAllow, Source: device.SourceHubDevice, HubMode: device.ModeAllow}) {
		t.Fatalf("capability should ignore global deny: %+v", capIgnoreGlobalDeny)
	}
	capHostAsk := device.EvaluateEffective("cap.k3s_logs", "", "auto", false, true)
	if capHostAsk != (device.PolicyDecision{Mode: device.ModeAsk, Source: device.SourceAgentLocal, HubMode: device.ModeAuto, AgentLocalAsk: true}) || capHostAsk.AutoReviewEligible("cap.k3s_logs") {
		t.Fatalf("capability require_approval must force human ask: %+v", capHostAsk)
	}
	capMissing := device.EvaluateEffective("cap.k3s_logs", "", "allow", true, false)
	if capMissing != (device.PolicyDecision{Mode: device.ModeDeny, Source: device.SourceAgentLocal, HubMode: device.ModeAllow, DenyReason: "agent_disabled"}) {
		t.Fatalf("missing capability must deny as agent_disabled: %+v", capMissing)
	}
}

func TestAutoReviewHardBlockedTools(t *testing.T) {
	decision := device.EvaluateEffective("run_command", "auto", "", false, false)
	for _, tool := range device.TerminalToolNames() {
		blocked := tool == "session_send"
		if device.IsAutoApprovalHardBlocked(tool) != blocked || decision.AutoReviewEligible(tool) != !blocked {
			t.Errorf("unexpected auto review decision for %s, want blocked = %v", tool, blocked)
		}
	}
}

func TestPolicyRank(t *testing.T) {
	for rank, mode := range []device.PolicyMode{device.ModeAllow, device.ModeAuto, device.ModeAsk, device.ModeDeny} {
		if got := device.PolicyRank(mode); got != rank {
			t.Errorf("rank of %q = %d, want %d", mode, got, rank)
		}
	}
	if got := device.PolicyRank("invalid"); got != -1 {
		t.Errorf("rank of unknown mode = %d, want -1", got)
	}
}
