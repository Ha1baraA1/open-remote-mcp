package agentrelease

import "encoding/base64"

// VerificationKeys returns the canonical public trust anchors for this source.
func (s *Source) VerificationKeys() []string {
	if s == nil || s.verifier == nil {
		return nil
	}
	keys := make([]string, 0, len(s.verifier.keys))
	for _, id := range s.verifier.KeyIDs() {
		keys = append(keys, "ed25519:"+base64.RawURLEncoding.EncodeToString(s.verifier.keys[id]))
	}
	return keys
}
