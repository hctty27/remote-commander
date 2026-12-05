package server

import (
 "context"
 "net/http"
 "strings"
 "time"
 "github.com/hctty27/remote-commander/internal/store"
)

const adminScope="admin:manage"

func(s *Server) requireAdmin(next http.Handler)http.Handler {
 if len(s.cfg.AdminSubjects)==0 && s.cfg.Environment!="production"{
  return s.requireMCPOrigin(s.requireBearer(s.cfg.AdminAPIToken,next))
 }
 client:=&http.Client{Timeout:5*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
 return s.requireMCPOrigin(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  if s.cfg.OAuthIssuer==""||len(s.cfg.AdminSubjects)==0 {http.Error(w,"admin authorization unavailable",503);return}
  var claims introspectionResponse
  var err error
  if len(r.Header.Values("Authorization"))==0 && s.cfg.AdminWebClientID!="" {
   // Browser cookies never authorize unsafe requests without exact Origin.
   if r.Method!=http.MethodGet&&r.Method!=http.MethodHead&&!s.webOrigin(r){http.Error(w,"forbidden origin",403);return}
   _,result,ok:=s.authenticateBrowser(w,r,s.adminFlow());if !ok{return};claims=result
  } else {
   token,ok:=bearerToken(r)
   if !ok||len(token)>8192{w.Header().Set("WWW-Authenticate","Bearer");http.Error(w,"unauthorized",401);return}
   claims,err=s.introspect(r.Context(),client,token)
   if err!=nil{http.Error(w,"authorization unavailable",503);return}
  }
  audience:=strings.TrimRight(s.cfg.PublicBaseURL,"/")+"/admin"
  valid,scoped:=claims.authorizedScope(audience,s.cfg.OAuthIssuer,adminScope,time.Now())
  if !valid||!validSubject(claims.Subject)||claims.Issuer!=s.cfg.OAuthIssuer||claims.Expires==0{
   w.Header().Set("WWW-Authenticate","Bearer error=\"invalid_token\"")
   http.Error(w,"unauthorized",401);return
  }
  allowed:=false
  for _,subject:=range s.cfg.AdminSubjects{if subject==claims.Subject{allowed=true;break}}
  if !scoped||!allowed{http.Error(w,"admin access denied",403);return}
  ctx:=store.WithAdminActor(r.Context(),claims.Issuer,claims.Subject)
  // Named admin requests are recorded without tokens or body contents.
  a,ok:=s.persistence.(auditStore)
  if !ok{http.Error(w,"audit store unavailable",503);return}
  auditCtx,cancel:=context.WithTimeout(ctx,3*time.Second)
  err=a.RecordAudit(auditCtx,store.AuditEvent{ActorKind:"admin",Issuer:claims.Issuer,Subject:claims.Subject,Action:"admin.request."+r.Method,Outcome:"success"})
  cancel()
  if err!=nil{http.Error(w,"audit store unavailable",503);return}
  if len(r.Header.Values("Authorization"))==0&&s.cfg.AdminWebClientID!=""{if _,ok:=s.adminWebSessions.get(readWebCookie(r,s.adminFlow().sessionCookie),time.Now());!ok||claims.Expires<=time.Now().Unix(){http.Error(w,"unauthorized",401);return}}
  next.ServeHTTP(w,r.WithContext(ctx))
 }))
}
