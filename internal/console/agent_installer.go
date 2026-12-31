package console

import (
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/Ha1baraA1/open-remote-mcp/deploy/installer"
)

func (s *Server) downloadAgentInstaller(w http.ResponseWriter, r *http.Request) {
	source, err := s.releaseSource(r.Context())
	if err != nil {
		writeError(w, r, http.StatusServiceUnavailable, "agent_installer_unavailable")
		return
	}
	name, script, err := installer.Render(r.PathValue("platform"), source)
	if errors.Is(err, installer.ErrUnknownPlatform) {
		writeError(w, r, http.StatusNotFound, codeNotFound)
		return
	}
	if err != nil {
		if !errors.Is(err, installer.ErrUnconfigured) {
			s.log.ErrorContext(r.Context(), "render Agent installer", "error", err)
		}
		writeError(w, r, http.StatusServiceUnavailable, "agent_installer_unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment; filename="+strconv.Quote(name))
	w.Header().Set("Content-Length", strconv.Itoa(len(script)))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = io.WriteString(w, script)
}
