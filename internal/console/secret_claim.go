package console

import (
	"net/http"
	"strings"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/console/secrets"
)

func claimSecret[T any](w http.ResponseWriter, r *http.Request, pending *secrets.Store[T], now func() time.Time) (T, bool) {
	if r.Method != http.MethodPost || isPrefetch(r) {
		writeError(w, r, http.StatusBadRequest, "token_claim_direct")
		var zero T
		return zero, false
	}
	info, _ := r.Context().Value(requestKey{}).(requestInfo)
	value, ok := pending.Claim(r.PathValue("key"), info.userID, now)
	if !ok {
		writeError(w, r, http.StatusNotFound, "token_unavailable")
	}
	return value, ok
}

func isPrefetch(r *http.Request) bool {
	for _, header := range []string{"Sec-Purpose", "Purpose"} {
		for _, value := range r.Header.Values(header) {
			for _, part := range strings.FieldsFunc(value, func(c rune) bool { return c == ',' || c == ';' }) {
				if strings.EqualFold(strings.TrimSpace(part), "prefetch") || strings.EqualFold(strings.TrimSpace(part), "prerender") {
					return true
				}
			}
		}
	}
	return false
}
