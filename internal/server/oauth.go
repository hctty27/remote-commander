package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const mcpReadScope = "devices:read"

type introspectionResponse struct {
	Active bool `json:"active"`
	Audience json.RawMessage `json:"aud"`
	Issuer string `json:"iss"`
	Subject string `json:"sub"`
	Scope string `json:"scope"`
	Expires int64 `json:"exp"`
	NotBefore int64 `json:"nbf"`
}

func (s *Server) resourceURL() string { return strings.TrimRight(s.cfg.PublicBaseURL, "/") + "/mcp" }

func (s *Server) handleProtectedResourceMetadata(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet { w.Header().Set("Allow", "GET"); http.Error(w,"method not allowed",405); return }
	writeJSON(w,200,map[string]any{
		"resource": s.resourceURL(),
		"authorization_servers": []string{s.cfg.OAuthIssuer},
		"scopes_supported": []string{mcpReadScope,sharedCatalogScope,sharedFileScope,sharedTreeScope,sharedCreateScope},
		"bearer_methods_supported": []string{"header"},
	})
}

func (s *Server) mcpAuthorization(next http.Handler) http.Handler {
	if s.cfg.OAuthIssuer == "" { return s.requireBearer(s.cfg.MCPAccessToken,next) }
	client := &http.Client{Timeout: 5*time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request) {
		challenge := "Bearer resource_metadata=\"" + strings.TrimRight(s.cfg.PublicBaseURL,"/") + "/.well-known/oauth-protected-resource/mcp\", scope=\"" + mcpReadScope + "\""
		token, ok := bearerToken(r)
		if !ok || len(token)>8192 { w.Header().Set("WWW-Authenticate",challenge); http.Error(w,"unauthorized",401);return }
		result, err := s.introspect(r.Context(),client,token)
		if err != nil { http.Error(w,"authorization service unavailable",503);return }
		valid, scoped := result.authorized(s.resourceURL(),s.cfg.OAuthIssuer,time.Now())
		if !valid { w.Header().Set("WWW-Authenticate",challenge+", error=\"invalid_token\"");http.Error(w,"unauthorized",401);return }
		if !scoped { w.Header().Set("WWW-Authenticate",challenge+", error=\"insufficient_scope\"");http.Error(w,"insufficient scope",403);return }
		if !validSubject(result.Subject) {
			w.Header().Set("WWW-Authenticate", challenge+", error=\"invalid_token\"")
			http.Error(w, "token has no valid account identity", 401)
			return
		}
		principal := accountIdentity{Issuer:s.cfg.OAuthIssuer, Subject:result.Subject}
		ctx:=context.WithValue(r.Context(), accountContextKey{}, principal)
		_,catalogScoped:=result.authorizedScope(s.resourceURL(),s.cfg.OAuthIssuer,sharedCatalogScope,time.Now())
		if catalogScoped&&result.Expires>time.Now().Unix(){ctx=context.WithValue(ctx,sharedCatalogScopeKey{},true)}
		_,fileScoped:=result.authorizedScope(s.resourceURL(),s.cfg.OAuthIssuer,sharedFileScope,time.Now())
		if fileScoped&&result.Expires>time.Now().Unix(){ctx=context.WithValue(ctx,sharedFileScopeKey{},time.Unix(result.Expires,0))}
		_,treeScoped:=result.authorizedScope(s.resourceURL(),s.cfg.OAuthIssuer,sharedTreeScope,time.Now())
		if treeScoped&&result.Expires>time.Now().Unix(){ctx=context.WithValue(ctx,sharedTreeScopeKey{},time.Unix(result.Expires,0))}
		_,createScoped:=result.authorizedScope(s.resourceURL(),s.cfg.OAuthIssuer,sharedCreateScope,time.Now())
		if createScoped&&s.cfg.FileCreateEnabled{ctx=context.WithValue(ctx,sharedCreateScopeKey{},time.Unix(result.Expires,0))}
		next.ServeHTTP(w,r.WithContext(ctx))
	})
}

func (s *Server) introspect(ctx context.Context,client *http.Client,token string) (introspectionResponse,error) {
	var result introspectionResponse
	form:=url.Values{"token":{token},"token_type_hint":{"access_token"}}
	req,err:=http.NewRequestWithContext(ctx,http.MethodPost,s.cfg.OAuthIntrospectionURL,strings.NewReader(form.Encode()))
	if err!=nil{return result,err}
	req.Header.Set("Content-Type","application/x-www-form-urlencoded")
	req.Header.Set("Accept","application/json")
	req.SetBasicAuth(url.QueryEscape(s.cfg.OAuthClientID),url.QueryEscape(s.cfg.OAuthClientSecret))
	resp,err:=client.Do(req)
	if err!=nil{return result,err}
	defer resp.Body.Close()
	if resp.StatusCode!=200{return result,fmt.Errorf("introspection HTTP %d",resp.StatusCode)}
	data,err:=io.ReadAll(io.LimitReader(resp.Body,65537))
	if err!=nil || len(data)>65536{return result,fmt.Errorf("invalid introspection response size")}
	err=json.Unmarshal(data,&result)
	return result,err
}

func (r introspectionResponse) authorized(resource,issuer string,now time.Time)(bool,bool){
	return r.authorizedScope(resource,issuer,mcpReadScope,now)
}

func (r introspectionResponse) authorizedScope(resource,issuer,requiredScope string,now time.Time)(bool,bool){
	// Remote Commander requires explicit issuer and expiration on every OAuth token.
	if !r.Active || issuer=="" || r.Issuer!=issuer || r.Expires<=now.Unix() || r.NotBefore>now.Unix(){return false,false}
	var aud []string
	if json.Unmarshal(r.Audience,&aud)!=nil {
		var single string
		if json.Unmarshal(r.Audience,&single)!=nil{return false,false}
		aud=[]string{single}
	}
	found:=false
	for _,a:=range aud{if a==resource{found=true}}
	if !found{return false,false}
	for _,scope:=range strings.Fields(r.Scope){if scope==requiredScope{return true,true}}
	return true,false
}

func (s *Server) handleListDevices(w http.ResponseWriter,r *http.Request){
	if r.Method!=http.MethodGet {w.Header().Set("Allow","GET");http.Error(w,"method not allowed",405);return}
	devices,err:=s.devices.List(r.Context())
	if err!=nil{http.Error(w,"unable to list devices",503);return}
	writeJSON(w,200,devices)
}
