package device

import "encoding/json"

// CapabilityArgumentDefaults projects only omitted defaults for approval. Callers
// supply the validated, hash-bound manifest and the decoded execution arguments.
func CapabilityArgumentDefaults(manifest CapabilityManifest, provided map[string]json.RawMessage) (map[string]json.RawMessage, bool) {
	var schema CapabilityInputSchema
	if provided == nil || json.Unmarshal(manifest.InputSchema, &schema) != nil {
		return nil, false
	}
	for _, required := range schema.Required {
		if _, ok := provided[required]; !ok {
			return nil, false
		}
	}
	for name, raw := range provided {
		prop, ok := schema.Properties[name]
		if !ok {
			return nil, false
		}
		switch prop.Type {
		case "string":
			if raw[0] != '"' {
				return nil, false
			}
		case "integer":
			if _, ok := parseStrictJSONInt64(raw); !ok {
				return nil, false
			}
		case "boolean":
			if !isStrictJSONBool(raw) {
				return nil, false
			}
		default:
			return nil, false
		}
	}
	defaults := make(map[string]json.RawMessage)
	for name, prop := range schema.Properties {
		if _, present := provided[name]; !present && prop.Default != nil {
			defaults[name] = prop.Default
		}
	}
	return defaults, true
}
