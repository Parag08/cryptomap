package httpapi

import (
	"log/slog"
	"net/http"
)

func writeStatus(w http.ResponseWriter, code int, status string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_, _ = w.Write([]byte(`{"status":"` + status + `"}` + "\n"))
}

// healthz is liveness: the process is up. It touches nothing else.
func healthz(w http.ResponseWriter, _ *http.Request) { writeStatus(w, http.StatusOK, "ok") }

// readyz is readiness. The cause of a failure goes to the log, not the
// response, which anyone can read.
func readyz(check ReadyChecker, log *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := check.Ready(r.Context()); err != nil {
			log.WarnContext(r.Context(), "not ready", "error", err.Error(), "request_id", RequestID(r.Context()))
			writeStatus(w, http.StatusServiceUnavailable, "unavailable")
			return
		}
		writeStatus(w, http.StatusOK, "ok")
	}
}
