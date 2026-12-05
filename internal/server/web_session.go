package server

import (
 "context"
 "crypto/sha256"
 "crypto/subtle"
 "encoding/base64"
 "encoding/json"
 "errors"
 "io"
 "net/http"
 "net/url"
 "strings"
 "sync"
 "time"
)

const webStateCookie="__Host-rc-login"
const webSessionCookie="__Host-rc-session"
const webScope="web:login"
const webSessionLimit=1024

type webPending struct{state,verifier string;expires time.Time}
type webSession struct{token,subject string;expires time.Time}
type webSessionStore struct{
 mu sync.Mutex
 pending map[[32]byte]webPending
 sessions map[[32]byte]webSession
}
func(w *webSessionStore) prune(now time.Time){
 for k,v:=range w.pending{if !now.Before(v.expires){delete(w.pending,k)}}
 for k,v:=range w.sessions{if !now.Before(v.expires){delete(w.sessions,k)}}
}
func(w *webSessionStore) start(key string,p webPending,now time.Time)bool{
 w.mu.Lock();defer w.mu.Unlock();w.prune(now)
 if len(w.pending)>=webSessionLimit{return false}
 if w.pending==nil{w.pending=make(map[[32]byte]webPending)}
 w.pending[sha256.Sum256([]byte(key))]=p
 return true
}
func(w *webSessionStore) take(key,state string,now time.Time)(webPending,bool){
 w.mu.Lock();defer w.mu.Unlock();w.prune(now)
 k:=sha256.Sum256([]byte(key));p,ok:=w.pending[k]
 if !ok||subtle.ConstantTimeCompare([]byte(p.state),[]byte(state))!=1{return webPending{},false}
 delete(w.pending,k);return p,true
}
func(w *webSessionStore) save(key string,session webSession,now time.Time)bool{
 w.mu.Lock();defer w.mu.Unlock();w.prune(now)
 if len(w.sessions)>=webSessionLimit{return false}
 if w.sessions==nil{w.sessions=make(map[[32]byte]webSession)}
 w.sessions[sha256.Sum256([]byte(key))]=session;return true
}
func(w *webSessionStore) get(key string,now time.Time)(webSession,bool){
 w.mu.Lock();defer w.mu.Unlock();w.prune(now)
 v,ok:=w.sessions[sha256.Sum256([]byte(key))];return v,ok
}
func(w *webSessionStore) remove(key string){
 w.mu.Lock();defer w.mu.Unlock();delete(w.sessions,sha256.Sum256([]byte(key)))
}
func(w *webSessionStore) cancel(key string){
 w.mu.Lock();defer w.mu.Unlock();delete(w.pending,sha256.Sum256([]byte(key)))
}
func webCookie(w http.ResponseWriter,name,value string,seconds int){
 http.SetCookie(w,&http.Cookie{Name:name,Value:value,Path:"/",MaxAge:seconds,Secure:true,HttpOnly:true,SameSite:http.SameSiteLaxMode})
}
func readWebCookie(r *http.Request,name string)string{
 v:="";for _,c:=range r.Cookies(){if c.Name==name{if v!=""||len(c.Value)!=43{return ""};v=c.Value}}
 return v
}
func(s *Server) webOrigin(r *http.Request)bool{
 v:=r.Header.Values("Origin");return len(v)==1&&v[0]==strings.TrimRight(s.cfg.PublicBaseURL,"/")
}
func(s *Server) webResource()string{return strings.TrimRight(s.cfg.PublicBaseURL,"/")+"/web"}
func(s *Server) webCallback()string{return strings.TrimRight(s.cfg.PublicBaseURL,"/")+"/auth/callback"}
func webHTTPClient()*http.Client{return &http.Client{Timeout:5*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}}
type browserFlow struct {
 store *webSessionStore
 clientID,clientSecret,resource,callback,login,destination string
 stateCookie,sessionCookie,requestScope,requiredScope string
 admin bool
 registration bool
}
func(s *Server) accountFlow()browserFlow{
 return browserFlow{store:&s.webSessions,clientID:s.cfg.WebClientID,clientSecret:s.cfg.WebClientSecret,resource:s.webResource(),callback:s.webCallback(),login:"/login",destination:"/web",stateCookie:webStateCookie,sessionCookie:webSessionCookie,requestScope:webScope+" "+mcpReadScope,requiredScope:webScope}
}
func(s *Server) adminFlow()browserFlow{
 origin:=strings.TrimRight(s.cfg.PublicBaseURL,"/")
 return browserFlow{store:&s.adminWebSessions,clientID:s.cfg.AdminWebClientID,clientSecret:s.cfg.AdminWebClientSecret,resource:origin+"/admin",callback:origin+"/admin/auth/callback",login:"/admin/login",destination:"/admin",stateCookie:"__Host-rc-admin-login",sessionCookie:"__Host-rc-admin-session",requestScope:adminScope,requiredScope:adminScope,admin:true}
}
func(s *Server) isNamedAdmin(subject string)bool{
 for _,v:=range s.cfg.AdminSubjects{if subject==v{return true}};return false
}
func(s *Server) handleWebLogin(w http.ResponseWriter,r *http.Request){s.loginBrowser(w,r,s.accountFlow())}
func(s *Server) handleWebRegister(w http.ResponseWriter,r *http.Request){
 if !s.cfg.WebRegistrationEnabled||s.cfg.WebClientID==""{http.NotFound(w,r);return}
 flow:=s.accountFlow();flow.registration=true;flow.login="/register";s.loginBrowser(w,r,flow)
}
func(s *Server) handleWebCallback(w http.ResponseWriter,r *http.Request){s.callbackBrowser(w,r,s.accountFlow())}
func(s *Server) authenticateWeb(w http.ResponseWriter,r *http.Request)(webSession,introspectionResponse,bool){return s.authenticateBrowser(w,r,s.accountFlow())}
func(s *Server) handleWebLogout(w http.ResponseWriter,r *http.Request){s.logoutBrowser(w,r,s.accountFlow())}
func(s *Server) handleAdminWebLogin(w http.ResponseWriter,r *http.Request){s.loginBrowser(w,r,s.adminFlow())}
func(s *Server) handleAdminWebCallback(w http.ResponseWriter,r *http.Request){s.callbackBrowser(w,r,s.adminFlow())}
func(s *Server) handleAdminWebLogout(w http.ResponseWriter,r *http.Request){s.logoutBrowser(w,r,s.adminFlow())}

func(s *Server) loginBrowser(w http.ResponseWriter,r *http.Request,flow browserFlow){
 if r.Method==http.MethodGet{
  label:="Sign in";link:=""
  if flow.registration{label="Create account";link=`<p><a href="/login">Already have an account? Sign in</a></p>`}else if !flow.admin&&s.cfg.WebRegistrationEnabled{link=`<p><a href="/register">Create an account</a></p>`}
  servePairingHTML(w,`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Remote Commander</title><h1>Remote Commander</h1><p>Continue using the configured identity provider.</p><form method="post" action="`+flow.login+`"><button type="submit">`+label+`</button></form>`+link+`</html>`)
  return
 }
 if r.Method!=http.MethodPost{w.Header().Set("Allow","GET, POST");http.Error(w,"method not allowed",405);return}
 if !s.webOrigin(r){http.Error(w,"forbidden origin",403);return}
 binding,e1:=newSecret();state,e2:=newSecret();verifier,e3:=newSecret()
 if e1!=nil||e2!=nil||e3!=nil{http.Error(w,"login unavailable",503);return}
 u,err:=url.Parse(s.cfg.WebAuthorizationURL);if err!=nil{http.Error(w,"login unavailable",503);return}
 sum:=sha256.Sum256([]byte(verifier))
 q:=url.Values{"response_type":{"code"},"client_id":{flow.clientID},"redirect_uri":{flow.callback},"scope":{flow.requestScope},"resource":{flow.resource},"state":{state},"code_challenge":{base64.RawURLEncoding.EncodeToString(sum[:])},"code_challenge_method":{"S256"}}
 if flow.registration{if flow.admin{http.Error(w,"registration unavailable",403);return};q.Set("prompt","create");q.Set("scope","openid "+flow.requestScope)}
 u.RawQuery=q.Encode()
 now:=time.Now()
 if old:=readWebCookie(r,flow.stateCookie);old!=""{flow.store.cancel(old)}
 if !flow.store.start(binding,webPending{state:state,verifier:verifier,expires:now.Add(5*time.Minute)},now){http.Error(w,"login capacity reached",503);return}
 webCookie(w,flow.stateCookie,binding,300)
 http.Redirect(w,r,u.String(),http.StatusSeeOther)
}
func(s *Server) exchangeBrowserCode(ctx context.Context,code,verifier string,flow browserFlow)(string,error){
 form:=url.Values{"grant_type":{"authorization_code"},"code":{code},"redirect_uri":{flow.callback},"code_verifier":{verifier},"resource":{flow.resource}}
 req,err:=http.NewRequestWithContext(ctx,http.MethodPost,s.cfg.WebTokenURL,strings.NewReader(form.Encode()));if err!=nil{return "",err}
 req.Header.Set("Content-Type","application/x-www-form-urlencoded");req.Header.Set("Accept","application/json")
 req.SetBasicAuth(url.QueryEscape(flow.clientID),url.QueryEscape(flow.clientSecret))
 resp,err:=webHTTPClient().Do(req);if err!=nil{return "",err};defer resp.Body.Close()
 if resp.StatusCode!=200{return "",errors.New("code exchange denied")}
 raw,err:=io.ReadAll(io.LimitReader(resp.Body,65537));if err!=nil||len(raw)>65536{return "",errors.New("invalid token response")}
 var token struct{AccessToken string `json:"access_token"`;TokenType string `json:"token_type"`}
 if err=json.Unmarshal(raw,&token);err!=nil||!strings.EqualFold(token.TokenType,"Bearer")||len(token.AccessToken)==0||len(token.AccessToken)>8192||strings.ContainsAny(token.AccessToken,"\r\n\t "){return "",errors.New("invalid access token")}
 return token.AccessToken,nil
}
func(s *Server) callbackBrowser(w http.ResponseWriter,r *http.Request,flow browserFlow){
 if r.Method!=http.MethodGet{w.Header().Set("Allow","GET");http.Error(w,"method not allowed",405);return}
 q:=r.URL.Query();binding:=readWebCookie(r,flow.stateCookie)
 if binding==""||len(q["state"])!=1||len(q.Get("state"))!=43{http.Error(w,"invalid login state",400);return}
 p,ok:=flow.store.take(binding,q.Get("state"),time.Now())
 if !ok{http.Error(w,"invalid login state",400);return}
 webCookie(w,flow.stateCookie,"",-1)
 if len(q["code"])!=1||len(q.Get("code"))==0||len(q.Get("code"))>4096||q.Has("error")||(q.Has("iss")&&(len(q["iss"])!=1||q.Get("iss")!=s.cfg.OAuthIssuer)){http.Error(w,"login denied",401);return}
 ctx,cancel:=context.WithTimeout(r.Context(),12*time.Second);defer cancel()
 token,err:=s.exchangeBrowserCode(ctx,q.Get("code"),p.verifier,flow)
 if err!=nil{http.Error(w,"login exchange failed",401);return}
 claims,err:=s.introspect(ctx,webHTTPClient(),token)
 if err!=nil{http.Error(w,"identity service unavailable",503);return}
 now:=time.Now();valid,scoped:=claims.authorizedScope(flow.resource,s.cfg.OAuthIssuer,flow.requiredScope,now)
 if !valid||!scoped||!validSubject(claims.Subject)||(flow.admin&&!s.isNamedAdmin(claims.Subject)){http.Error(w,"web access denied",403);return}
 expiry:=time.Unix(claims.Expires,0);if cap:=now.Add(30*time.Minute);expiry.After(cap){expiry=cap}
 seconds:=int(expiry.Sub(now)/time.Second);if seconds<1{http.Error(w,"web access expired",403);return}
 key,err:=newSecret();if err!=nil{http.Error(w,"login unavailable",503);return}
 if old:=readWebCookie(r,flow.sessionCookie);old!=""{flow.store.remove(old)}
 if !flow.store.save(key,webSession{token:token,subject:claims.Subject,expires:expiry},now){http.Error(w,"session capacity reached",503);return}
 webCookie(w,flow.sessionCookie,key,seconds)
 http.Redirect(w,r,flow.destination,http.StatusSeeOther)
}
// Revalidate the opaque browser session and current provider claims on every
// authenticated request. Cookie auth never falls back to bearer auth.
func(s *Server) authenticateBrowser(w http.ResponseWriter,r *http.Request,flow browserFlow)(webSession,introspectionResponse,bool){
 key:=readWebCookie(r,flow.sessionCookie)
 var empty introspectionResponse
 if key==""{http.Error(w,"sign in required",401);return webSession{},empty,false}
 session,ok:=flow.store.get(key,time.Now())
 if !ok{http.Error(w,"sign in required",401);return webSession{},empty,false}
 claims,err:=s.introspect(r.Context(),webHTTPClient(),session.token)
 if err!=nil{http.Error(w,"identity service unavailable",503);return webSession{},empty,false}
 valid,scoped:=claims.authorizedScope(flow.resource,s.cfg.OAuthIssuer,flow.requiredScope,time.Now())
 if !valid||!scoped||!validSubject(claims.Subject)||claims.Subject!=session.subject||(flow.admin&&!s.isNamedAdmin(claims.Subject)){flow.store.remove(key);webCookie(w,flow.sessionCookie,"",-1);http.Error(w,"sign in required",401);return webSession{},empty,false}
 if _,ok:=flow.store.get(key,time.Now());!ok{http.Error(w,"sign in required",401);return webSession{},empty,false}
 return session,claims,true
}
func(s *Server) handleWebSession(w http.ResponseWriter,r *http.Request){
 if r.Method!=http.MethodGet{w.Header().Set("Allow","GET");http.Error(w,"method not allowed",405);return}
 session,_,ok:=s.authenticateWeb(w,r);if !ok{return}
 writeJSON(w,200,map[string]any{"authenticated":true,"subject":session.subject,"expires_at":session.expires})
}
func(s *Server) logoutBrowser(w http.ResponseWriter,r *http.Request,flow browserFlow){
 if r.Method!=http.MethodPost{w.Header().Set("Allow","POST");http.Error(w,"method not allowed",405);return}
 if !s.webOrigin(r){http.Error(w,"forbidden origin",403);return}
 flow.store.remove(readWebCookie(r,flow.sessionCookie));flow.store.cancel(readWebCookie(r,flow.stateCookie))
 webCookie(w,flow.sessionCookie,"",-1);webCookie(w,flow.stateCookie,"",-1);w.WriteHeader(204)
}
