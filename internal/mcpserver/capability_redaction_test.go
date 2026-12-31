package mcpserver

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestScrubCapabilityManifestScalarDefaultsAndEscapedLiterals(t *testing.T) {
	redactor, err := config.NewOutputRedactor(config.OutputRedactionConfig{
		Enabled:    true,
		PrivateIPs: true,
		Rules:      []config.OutputRule{{Name: "sequence", Pattern: `^812345$`}},
	})
	testutil.NoError(t, err)
	const original = `{
		"type":"object",
		"properties":{
			"password":{"type":"integer","minimum":0,"maximum":999999,"default":654321},
			"api_key":{"type":"boolean","default":false},
			"sequence":{"type":"integer","minimum":0,"maximum":999999,"default":812345},
			"host":{"type":"string","minLength":1,"maxLength":32,"default":"10.0.0.8","pattern":"^10\\.0\\.0\\.8$"},
			"subnet":{"type":"string","minLength":1,"maxLength":32,"enum":["10.0.0.9","10.0.0.7"],"pattern":"^10\\.0\\.0\\.[79]$"},
			"service":{"type":"string","minLength":1,"maxLength":32,"pattern":"^(prod|10\\.0\\.0\\.6)$"},
			"alias":{"type":"string","minLength":1,"maxLength":32,"pattern":"^\\x38\\x31\\x32\\x33\\x34\\x35$"},
			"limit":{"type":"integer","minimum":0,"maximum":9223372036854775807,"default":9007199254740993},
			"dry_run":{"type":"boolean","default":false},
			"label":{"type":"string","minLength":1,"maxLength":32,"pattern":"^[a-z]+\\.[a-z]+$"}
		},
		"required":["label"],
		"additionalProperties":false
	}`
	manifest := device.CapabilityManifest{
		Name:              "sync_records",
		Summary:           "Synchronize records",
		ParamsSummary:     []string{"password?", "api_key?", "sequence?", "host?", "subnet?", "service?", "alias?", "limit?", "dry_run?", "label"},
		InputSchema:       json.RawMessage(original),
		MaxTimeoutSeconds: 30,
		ContractHash:      strings.Repeat("f", 64),
	}
	if !manifest.Valid() {
		t.Fatal("invalid manifest fixture")
	}
	clean, changed, err := scrubCapabilityManifest(redactor, manifest)
	testutil.NoError(t, err)
	if !changed || !clean.Valid() || string(manifest.InputSchema) != original {
		t.Fatalf("unexpected schema projection: changed=%v schema=%s", changed, clean.InputSchema)
	}
	var schema device.CapabilityInputSchema
	testutil.NoError(t, json.Unmarshal(clean.InputSchema, &schema))
	for _, name := range []string{"password", "api_key", "sequence", "host", "subnet", "service", "alias"} {
		prop := schema.Properties[name]
		if prop.Default != nil || prop.Enum != nil || prop.Pattern != nil {
			t.Errorf("%s still has sensitive constraints in %s", name, clean.InputSchema)
		}
	}
	if string(schema.Properties["limit"].Maximum) != "9223372036854775807" ||
		string(schema.Properties["limit"].Default) != "9007199254740993" ||
		string(schema.Properties["dry_run"].Default) != "false" ||
		*schema.Properties["label"].Pattern != `^[a-z]+\.[a-z]+$` {
		t.Fatalf("ordinary constraints changed: %s", clean.InputSchema)
	}
	again, changed, err := scrubCapabilityManifest(redactor, clean)
	testutil.NoError(t, err)
	if changed || string(again.InputSchema) != string(clean.InputSchema) {
		t.Fatalf("clean constraints reported redaction: %s", again.InputSchema)
	}
}
