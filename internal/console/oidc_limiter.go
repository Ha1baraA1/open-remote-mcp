package console

import (
	"net/http"
	"strconv"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/authlimit"
	"github.com/Ha1baraA1/open-remote-mcp/internal/i18n"
)

const (
	oidcAccountPerIP   = 30
	oidcAccountPerUser = 8
	oidcAccountGlobal  = 256
)

// OIDCLimiters holds the independent Console OIDC budgets.
type OIDCLimiters struct {
	login, callback, account *authlimit.Limiter
}

func NewOIDCLimiters(onReject func(limiter, dimension string)) *OIDCLimiters {
	limits := &OIDCLimiters{
		login:    newOIDCIPLimiter(oidcLoginPerIP, oidcLoginGlobal),
		callback: newOIDCIPLimiter(oidcCallbackPerIP, oidcCallbackGlobal),
		account:  newOIDCAccountLimiter(),
	}
	if onReject != nil {
		limits.login.SetOnReject(func(dimension string) { onReject("oidc_login", dimension) })
		limits.callback.SetOnReject(func(dimension string) { onReject("oidc_callback", dimension) })
		limits.account.SetOnReject(func(dimension string) { onReject("oidc_account", dimension) })
	}
	return limits
}

func newOIDCIPLimiter(perIP, global int) *authlimit.Limiter {
	return authlimit.New(authlimit.Dimension{Name: "global", Limit: global},
		authlimit.Dimension{Name: "ip", Limit: perIP})
}

func newOIDCAccountLimiter() *authlimit.Limiter {
	return authlimit.New(authlimit.Dimension{Name: "global", Limit: oidcAccountGlobal},
		authlimit.Dimension{Name: "ip", Limit: oidcAccountPerIP},
		authlimit.Dimension{Name: "user", Limit: oidcAccountPerUser})
}

func writeRateLimitProblem(w http.ResponseWriter, r *http.Request, retryAfter int) {
	writeProblem(w, r, Problem{Status: http.StatusTooManyRequests, Code: "rate_limited", RetryAfter: retryAfter})
}

func writeOIDCAuthRateLimit(w http.ResponseWriter, r *http.Request, decision authlimit.Decision) {
	seconds := int(decision.RetryAfter / time.Second)
	if wantsJSON(r) {
		writeRateLimitProblem(w, r, seconds)
		return
	}
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
	http.Error(w, i18n.T(i18n.FromRequestOr(r, i18n.En), "console.login.rate_limited"), http.StatusTooManyRequests)
}
