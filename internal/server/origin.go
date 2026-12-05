package server

import (
	"net/http"
	"strings"
)

// Non-browser MCP clients may omit Origin. Browser requests must come from
// the configured public origin, never a reflected Host or forwarded header.
func (s *Server) requireMCPOrigin(next http.Handler) http.Handler {
	allowed := strings.TrimRight(s.cfg.PublicBaseURL, "/")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origins := r.Header.Values("Origin")
		if len(origins) > 0 && (len(origins) != 1 || origins[0] != allowed) {
			http.Error(w, "forbidden origin", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}
