package config

import (
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"
)

type Config struct {
	Environment            string
	HTTPAddr               string
	PublicBaseURL          string
	DatabaseURL            string
	OAuthIssuer string
	OAuthIntrospectionURL string
	OAuthClientID string
	OAuthClientSecret string
	WebAuthorizationURL string
	WebTokenURL string
	WebClientID string
	WebClientSecret string
	WebRegistrationEnabled bool
	AdminWebClientID string
	AdminWebClientSecret string
	ApprovalReviewerSubjects []string
	RuntimeApprovalRequired bool
	FileCreateEnabled bool
	AdminSubjects []string
	MCPAccessToken         string
	AdminAPIToken          string
	AgentHeartbeatInterval time.Duration
	PairingTokenTTL        time.Duration
}

func Load() (Config, error) {
	cfg := Config{
		Environment:            env("APP_ENV", "development"),
		HTTPAddr:               env("HTTP_ADDR", ":8080"),
		PublicBaseURL:          env("PUBLIC_BASE_URL", "http://localhost:8080"),
		DatabaseURL:             strings.TrimSpace(os.Getenv("DATABASE_URL")),
		OAuthIssuer: strings.TrimSpace(os.Getenv("OAUTH_ISSUER")),
		OAuthIntrospectionURL: strings.TrimSpace(os.Getenv("OAUTH_INTROSPECTION_URL")),
		OAuthClientID: strings.TrimSpace(os.Getenv("OAUTH_INTROSPECTION_CLIENT_ID")),
		OAuthClientSecret: os.Getenv("OAUTH_INTROSPECTION_CLIENT_SECRET"),
		WebAuthorizationURL: strings.TrimSpace(os.Getenv("WEB_OAUTH_AUTHORIZATION_URL")),
		WebTokenURL: strings.TrimSpace(os.Getenv("WEB_OAUTH_TOKEN_URL")),
		WebClientID: strings.TrimSpace(os.Getenv("WEB_OAUTH_CLIENT_ID")),
		WebClientSecret: os.Getenv("WEB_OAUTH_CLIENT_SECRET"),
		AdminWebClientID: strings.TrimSpace(os.Getenv("ADMIN_WEB_OAUTH_CLIENT_ID")),
		AdminWebClientSecret: os.Getenv("ADMIN_WEB_OAUTH_CLIENT_SECRET"),
		ApprovalReviewerSubjects: strings.Fields(os.Getenv("APPROVAL_REVIEWER_SUBJECTS")),
		AdminSubjects: strings.Fields(os.Getenv("ADMIN_OAUTH_SUBJECTS")),
		MCPAccessToken:          strings.TrimSpace(os.Getenv("MCP_ACCESS_TOKEN")),
		AdminAPIToken:           strings.TrimSpace(os.Getenv("ADMIN_API_TOKEN")),
		AgentHeartbeatInterval: 15 * time.Second,
		PairingTokenTTL:         10 * time.Minute,
	}

	if raw := strings.TrimSpace(os.Getenv("FILE_CREATE_ENABLED")); raw != "" {
		switch raw {case "true":cfg.FileCreateEnabled=true;case "false":default:return Config{},fmt.Errorf("FILE_CREATE_ENABLED must be true or false")}
	}
	if raw := strings.TrimSpace(os.Getenv("RUNTIME_APPROVAL_REQUIRED")); raw != "" {
		switch raw {case "true":cfg.RuntimeApprovalRequired=true;case "false":default:return Config{},fmt.Errorf("RUNTIME_APPROVAL_REQUIRED must be true or false")}
	}
	if raw := strings.TrimSpace(os.Getenv("WEB_REGISTRATION_ENABLED")); raw != "" {
		switch raw {case "true":cfg.WebRegistrationEnabled=true;case "false":default:return Config{},fmt.Errorf("WEB_REGISTRATION_ENABLED must be true or false")}
	}
	if raw := strings.TrimSpace(os.Getenv("AGENT_HEARTBEAT_INTERVAL")); raw != "" {
		interval, err := time.ParseDuration(raw)
		if err != nil {
			return Config{}, fmt.Errorf("parse AGENT_HEARTBEAT_INTERVAL: %w", err)
		}
		cfg.AgentHeartbeatInterval = interval
	}
	if raw := strings.TrimSpace(os.Getenv("PAIRING_TOKEN_TTL")); raw != "" {
		ttl, err := time.ParseDuration(raw)
		if err != nil {
			return Config{}, fmt.Errorf("parse PAIRING_TOKEN_TTL: %w", err)
		}
		cfg.PairingTokenTTL = ttl
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func (c Config) Validate() error {
	if strings.TrimSpace(c.HTTPAddr) == "" {
		return fmt.Errorf("HTTP_ADDR must not be empty")
	}
	if len(c.DatabaseURL) == 0 {
		return fmt.Errorf("DATABASE_URL must be configured")
	}
	databaseURL, err := url.Parse(c.DatabaseURL)
	if err != nil || databaseURL.Host == "" || (databaseURL.Scheme != "postgres" && databaseURL.Scheme != "postgresql") {
		return fmt.Errorf("DATABASE_URL must be a valid postgres:// or postgresql:// URL")
	}
	if c.OAuthIssuer == "" && len(c.MCPAccessToken) < 32 {
		return fmt.Errorf("MCP_ACCESS_TOKEN must contain at least 32 characters")
	}
	if len(c.AdminSubjects)==0 && len(c.AdminAPIToken) < 32 {
		return fmt.Errorf("ADMIN_API_TOKEN must contain at least 32 characters")
	}
	if c.MCPAccessToken != "" && c.MCPAccessToken == c.AdminAPIToken { return fmt.Errorf("MCP and admin credentials must be different") }
	if c.OAuthIssuer != "" || c.OAuthIntrospectionURL != "" || c.OAuthClientID != "" || c.OAuthClientSecret != "" {
		for _, raw := range []string{c.OAuthIssuer,c.OAuthIntrospectionURL} {
			u, err := url.Parse(raw); if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" { return fmt.Errorf("OAuth issuer and introspection URL must be absolute HTTPS URLs without user info, query or fragment") }
		}
		if c.OAuthClientID == "" || c.OAuthClientSecret == "" { return fmt.Errorf("OAuth introspection credentials required") }
	}
	if len(c.AdminSubjects)>0 {
		if c.OAuthIssuer=="" || len(c.AdminSubjects)>100 {return fmt.Errorf("admin subjects require OAuth and at most 100 entries")}
		if c.AdminAPIToken!="" {return fmt.Errorf("remove ADMIN_API_TOKEN when ADMIN_OAUTH_SUBJECTS is configured")}
		for _,subject:=range c.AdminSubjects {
			if subject==""||len(subject)>255||strings.ContainsAny(subject,"\r\n\t ") {return fmt.Errorf("invalid admin subject")}
		}
	}
	if (c.RuntimeApprovalRequired||c.FileCreateEnabled)&&(c.OAuthIssuer==""||len(c.ApprovalReviewerSubjects)==0){return fmt.Errorf("operation approvals require OAuth and named approval reviewers")}
	if len(c.ApprovalReviewerSubjects)>0 {
		if c.OAuthIssuer=="" {return fmt.Errorf("approval reviewers require OAuth")}
		if len(c.ApprovalReviewerSubjects)>100 {return fmt.Errorf("too many approval reviewer subjects")}
		for _,subject:=range c.ApprovalReviewerSubjects {
			if subject=="" || len(subject)>255 || strings.ContainsAny(subject,"\r\n\t ") {return fmt.Errorf("invalid approval reviewer subject")}
		}
	}
	if c.AgentHeartbeatInterval < 5*time.Second || c.AgentHeartbeatInterval > time.Minute {
		return fmt.Errorf("AGENT_HEARTBEAT_INTERVAL must be between 5s and 1m")
	}
	if c.PairingTokenTTL < time.Minute || c.PairingTokenTTL > 30*time.Minute {
		return fmt.Errorf("PAIRING_TOKEN_TTL must be between 1m and 30m")
	}

	publicURL, err := url.ParseRequestURI(c.PublicBaseURL)
	if err != nil || publicURL.Host == "" || publicURL.User != nil || publicURL.RawQuery != "" || publicURL.Fragment != "" || (publicURL.Path != "" && publicURL.Path != "/") || (publicURL.Scheme != "http" && publicURL.Scheme != "https") {
		return fmt.Errorf("PUBLIC_BASE_URL must be an absolute http or https URL")
	}
	if c.WebAuthorizationURL!=""||c.WebTokenURL!=""||c.WebClientID!=""||c.WebClientSecret!="" {
		if c.OAuthIssuer==""||publicURL.Scheme!="https"||c.WebClientID==""||c.WebClientSecret==""||c.WebClientID==c.OAuthClientID{return fmt.Errorf("web login requires HTTPS, OAuth and a distinct confidential web client")}
		for _,raw:=range []string{c.WebAuthorizationURL,c.WebTokenURL}{
			u,e:=url.Parse(raw);if e!=nil||u.Scheme!="https"||u.Hostname()==""||u.User!=nil||u.Fragment!=""||u.RawQuery!=""||u.ForceQuery||u.Opaque!=""{return fmt.Errorf("web OAuth endpoints must be absolute HTTPS URLs without credentials, query or fragment")}
		}
	}
	if c.WebRegistrationEnabled&&c.WebClientID==""{return fmt.Errorf("web registration requires web OAuth")}
	if c.AdminWebClientID!=""||c.AdminWebClientSecret!="" {
		if c.WebClientID==""||c.AdminWebClientID==""||c.AdminWebClientSecret==""||c.AdminWebClientID==c.WebClientID||c.AdminWebClientID==c.OAuthClientID||len(c.AdminSubjects)==0{return fmt.Errorf("admin browser login requires web OAuth, named administrators and a separate confidential client")}
	}
	if c.Environment == "production" {
		if publicURL.Scheme != "https" {
			return fmt.Errorf("PUBLIC_BASE_URL must use https in production")
		}
		if c.OAuthIssuer == "" {
			return fmt.Errorf("production requires OAuth; static MCP tokens are development only")
		}
		if len(c.AdminSubjects)==0 || c.AdminAPIToken!="" {
			return fmt.Errorf("production requires named OAuth administrators; shared admin token is development only")
		}
	}
	return nil
}

func env(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}
