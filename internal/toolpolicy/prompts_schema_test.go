//go:build linux || windows || darwin

package toolpolicy

import (
	"maps"
	"slices"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/executor"
	"github.com/Ha1baraA1/open-remote-mcp/internal/terminal"
)

func TestReviewToolsMatchExposedToolSchemas(t *testing.T) {
	exposed := make(map[string]device.Tool)
	for _, tool := range append(executor.Tools(), terminal.Tools()...) {
		if device.IsAutoApprovalHardBlocked(tool.Name) {
			if _, ok := reviewTools[tool.Name]; ok {
				t.Errorf("hard-blocked tool %q must not be present in reviewTools", tool.Name)
			}
			continue
		}
		exposed[tool.Name] = tool
	}

	gotTools := slices.Sorted(maps.Keys(reviewTools))
	wantTools := slices.Sorted(maps.Keys(exposed))
	if !slices.Equal(gotTools, wantTools) {
		t.Fatalf("reviewTools keys = %v, want %v", gotTools, wantTools)
	}

	for _, name := range wantTools {
		tool := exposed[name]
		spec := reviewTools[name]
		props, _ := tool.InputSchema["properties"].(map[string]any)
		wantProps := slices.Sorted(maps.Keys(props))

		reviewed := make(map[string]struct{}, len(spec.required)+len(spec.optional)+1)
		for _, field := range spec.required {
			reviewed[field] = struct{}{}
		}
		for _, field := range spec.optional {
			reviewed[field] = struct{}{}
		}
		gotProps := slices.Sorted(maps.Keys(reviewed))
		if !slices.Equal(gotProps, wantProps) {
			t.Errorf("%s reviewTools fields = %v, schema properties = %v", name, gotProps, wantProps)
		}
	}
}
