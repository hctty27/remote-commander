package server

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
	"sync"
	
	"github.com/hctty27/remote-commander/internal/config"
	"github.com/hctty27/remote-commander/internal/device"
)

type Server struct {
	cfg         config.Config
	devices     *device.Registry
	identities  IdentityStore
	persistence Persistence
	webSessions webSessionStore
	adminWebSessions webSessionStore
	fileCreateDrafts createDraftStore
	rpcSessions sync.Map // session ID -> *rpc.Session
}

func New(cfg config.Config, persistence ...Persistence) *Server {
	var repository device.Repository = device.NewMemoryRepository()
	var identities IdentityStore
	if len(persistence) > 0 && persistence[0] != nil {
		repository = persistence[0]
		identities = persistence[0]
	}
	s := &Server{
		cfg:        cfg,
		devices:    device.NewRegistryWithRepository(repository),
		identities: identities,
	}
	if len(persistence) > 0 {
		s.persistence = persistence[0]
	}
	return s
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleRoot)
	mux.HandleFunc("/healthz", s.handleHealth)
	mux.HandleFunc("/readyz", s.handleReady)
	if s.cfg.WebClientID!="" {
		mux.HandleFunc("/login",s.handleWebLogin)
		if s.cfg.WebRegistrationEnabled{mux.HandleFunc("/register",s.handleWebRegister)}
		mux.HandleFunc("/auth/callback",s.handleWebCallback)
		mux.HandleFunc("/logout",s.handleWebLogout)
		mux.Handle("/api/session",s.requireMCPOrigin(http.HandlerFunc(s.handleWebSession)))
		mux.Handle("/api/web/devices",s.requireMCPOrigin(http.HandlerFunc(s.handleWebDevices)))
		mux.HandleFunc("/web",s.handleWebPage)
	}
	if s.cfg.AdminWebClientID!="" {
		mux.HandleFunc("/admin/login",s.handleAdminWebLogin)
		mux.HandleFunc("/admin/auth/callback",s.handleAdminWebCallback)
		mux.HandleFunc("/admin/logout",s.handleAdminWebLogout)
	}
	mux.HandleFunc("/admin", s.handleAdminPage)
	mux.HandleFunc("/pair", s.handlePairPage)
	mux.Handle("/mcp", s.requireMCPOrigin(s.mcpAuthorization(s.newMCPHandler())))
	if s.cfg.OAuthIssuer != "" {
		mux.HandleFunc("/.well-known/oauth-protected-resource/mcp", s.handleProtectedResourceMetadata)
		mux.HandleFunc("/.well-known/oauth-protected-resource", s.handleProtectedResourceMetadata)
	}
	mux.Handle("/api/approval-review",s.requireMCPOrigin(s.requireApprovalReviewer(http.HandlerFunc(s.handleApprovalReview))))
	if s.cfg.FileCreateEnabled{mux.Handle("/api/approval-review/file-create",s.requireMCPOrigin(s.requireApprovalReviewer(http.HandlerFunc(s.handleFileCreateReview))))}
	if s.cfg.RuntimeApprovalRequired{mux.Handle("/api/approval-review/decision",s.requireMCPOrigin(s.requireApprovalReviewer(http.HandlerFunc(s.handleRuntimeApprovalDecision))))}
	mux.Handle("/api/audit",s.requireAdmin(http.HandlerFunc(s.handleAudit)))
	mux.Handle("/api/capability-grants",s.requireAdmin(http.HandlerFunc(s.handleCapabilityGrants)))
	mux.Handle("/api/access-grants", s.requireAdmin( http.HandlerFunc(s.handleAccessGrants)))
	mux.Handle("/api/devices", s.requireAdmin( http.HandlerFunc(s.handleListDevices)))
	mux.Handle("/api/pairings", s.requireAdmin( http.HandlerFunc(s.handleCreatePairing)))
	mux.Handle("/api/devices/", s.requireAdmin( http.HandlerFunc(s.handleDeviceAdmin)))
	mux.HandleFunc("/api/agent/pair", s.handlePairDevice)
	mux.HandleFunc("/agent/connect", s.handleAgentConnection)
	return securityHeaders(mux)
}

func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"name": "Remote Commander", "version": "0.2.0-dev",
		"public_url": s.cfg.PublicBaseURL, "mcp": "/mcp", "health": "/healthz",
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "time": time.Now().UTC()})
}

func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.persistence == nil {
		http.Error(w, "persistence is not configured", http.StatusServiceUnavailable)
		return
	}
	if err := s.persistence.Ping(r.Context()); err != nil {
		http.Error(w, "database is unavailable", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ready"})
}

func (s *Server) requireBearer(expected string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !validBearer(r, expected) {
			w.Header().Set("WWW-Authenticate", "Bearer realm=\"Remote Commander\"")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func validBearer(r *http.Request, expected string) bool {
	provided, ok := bearerToken(r)
	if !ok || expected == "" || len(provided) != len(expected) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
}

func bearerToken(r *http.Request) (string, bool) {
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || parts[1] == "" {
		return "", false
	}
	return parts[1], true
}

func newSecret() (string, error) {
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}

func hashSecret(value string) []byte {
	sum := sha256.Sum256([]byte(value))
	return sum[:]
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func decodeJSON(w http.ResponseWriter, r *http.Request, destination any, maxBytes int64) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("request body must contain exactly one JSON value")
	}
	return nil
}
