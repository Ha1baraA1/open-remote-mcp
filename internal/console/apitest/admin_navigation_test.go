package apitest

import (
	"net/http"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestNonAdminNavigationShowsAppAndAPIsStayForbidden(t *testing.T) {
	f := newFixture(t)
	for _, path := range []string{"/admin/users", "/admin/oidc-providers", "/admin/policies", "/admin/settings", "/admin/dashboard", "/admin/maintenance", "/admin/audit"} {
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			w := f.request(method, path, nil, asBob)
			if w.Code != http.StatusForbidden || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") {
				t.Fatalf("%s %s: %d %v %s", method, path, w.Code, w.Header(), w.Body.String())
			}
			testutil.Requiref(t, method != http.MethodGet || strings.Contains(w.Body.String(), `id="root"`), "%s did not serve the app shell", path)
			testutil.Requiref(t, method != http.MethodHead || w.Body.Len() == 0, "HEAD %s returned a response body", path)
		}
	}
	for _, path := range []string{"/api/admin/users", "/api/admin/settings", "/api/admin/oidc-providers"} {
		w := f.request(http.MethodGet, path, nil, asBob)
		assertConsoleProblem(t, w, http.StatusForbidden, "forbidden")
	}
}
