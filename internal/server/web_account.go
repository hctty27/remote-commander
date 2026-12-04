package server

import (
 "context"
 "net/http"
 "time"
 "github.com/hctty27/remote-commander/internal/device"
)

// Device inventory is a distinct permission. The account is derived from the
// live web token, never supplied by the browser. No remote RPC is dispatched.
func(s *Server) handleWebDevices(w http.ResponseWriter,r *http.Request){
 if r.Method!=http.MethodGet{w.Header().Set("Allow","GET");http.Error(w,"method not allowed",405);return}
 if r.URL.RawQuery!=""{http.Error(w,"unexpected query parameters",400);return}
 _,claims,ok:=s.authenticateWeb(w,r);if !ok{return}
 ctx:=context.WithValue(r.Context(),accountContextKey{},accountIdentity{Issuer:claims.Issuer,Subject:claims.Subject})
 valid,scoped:=claims.authorizedScope(s.webResource(),s.cfg.OAuthIssuer,mcpReadScope,time.Now())
 if !valid||!scoped{
  if err:=s.auditRead(ctx,"web.devices.list","","denied");err!=nil{http.Error(w,"audit unavailable",503);return}
  http.Error(w,"device read access denied",403);return
 }
 ctx,cancel:=context.WithTimeout(ctx,5*time.Second);defer cancel()
 devices,err:=s.visibleDevices(ctx)
 if err!=nil{_ = s.auditRead(ctx,"web.devices.list","","error");http.Error(w,"device inventory unavailable",503);return}
 if err:=s.auditRead(ctx,"web.devices.list","","success");err!=nil{http.Error(w,"audit unavailable",503);return}
 if _,ok:=s.webSessions.get(readWebCookie(r,webSessionCookie),time.Now());!ok||claims.Expires<=time.Now().Unix(){http.Error(w,"sign in required",401);return}
 if devices==nil{devices=[]device.Device{}}
 writeJSON(w,200,devices)
}

func(s *Server) handleWebPage(w http.ResponseWriter,r *http.Request){
 if r.Method!=http.MethodGet{w.Header().Set("Allow","GET");http.Error(w,"method not allowed",405);return}
 servePairingHTML(w,webAccountPage)
}

const webAccountPage=`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Remote Commander · My devices</title><style>
:root{color-scheme:light dark;font:16px system-ui}body{margin:24px auto;padding:0 16px;max-width:880px}
header{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}h1{font-size:1.5rem}
button,a{font:inherit}button{padding:8px 14px;cursor:pointer}article{border:1px solid #8886;border-radius:8px;padding:12px;margin:10px 0;overflow-wrap:anywhere}
p{overflow-wrap:anywhere}
</style></head><body>
<header><h1>Remote Commander · My devices</h1><button id="logout" type="button" disabled>Sign out</button></header>
<p id="identity" role="status">Checking session…</p><p><a href="/login">Sign in</a> · <button id="refresh" type="button" disabled>Refresh devices</button></p>
<p id="status" role="status"></p><main id="devices"></main>
<script nonce="__NONCE__">
const identity=document.getElementById('identity'),status=document.getElementById('status'),devices=document.getElementById('devices');
const refresh=document.getElementById('refresh'),logout=document.getElementById('logout');
let generation=0;
async function load(){
 const current=++generation;
 refresh.disabled=true;devices.replaceChildren();status.textContent='';identity.textContent='Checking session…';
 try{
  const session=await fetch('/api/session',{cache:'no-store',credentials:'same-origin'});
  if(current!==generation)return;
  if(session.status===401){identity.textContent='Sign in required.';logout.disabled=true;return;}
  if(!session.ok)throw new Error('Session request failed: HTTP '+session.status);
  const user=await session.json();if(current!==generation)return;
  identity.textContent='Signed in as '+user.subject;logout.disabled=false;
  const response=await fetch('/api/web/devices',{cache:'no-store',credentials:'same-origin'});
  if(current!==generation)return;
  if(response.status===401){identity.textContent='Session expired. Sign in again.';logout.disabled=true;return;}
  if(response.status===403){status.textContent='Device read permission not granted.';return;}
  if(!response.ok)throw new Error('Device request failed: HTTP '+response.status);
  const rows=await response.json();if(current!==generation)return;
  for(const d of rows){
   const panel=document.createElement('article'),title=document.createElement('strong'),detail=document.createElement('p');
   title.textContent=d.name+' ('+d.id+')';detail.textContent=[d.connected?'Online':'Offline',d.os,d.architecture,d.agent_version].filter(Boolean).join(' · ');
   panel.append(title,detail);devices.append(panel);
  }
  status.textContent=rows.length?rows.length+' authorized devices':'No authorized devices.';
 }catch(e){if(current===generation)status.textContent=e.message||'Request failed';}
 finally{if(current===generation)refresh.disabled=false;}
}
refresh.addEventListener('click',load);
logout.addEventListener('click',async()=>{
 const current=++generation;logout.disabled=true;refresh.disabled=true;devices.replaceChildren();identity.textContent='Signing out…';status.textContent='';
 try{
  const r=await fetch('/logout',{method:'POST',credentials:'same-origin',cache:'no-store'});
  if(!r.ok)throw new Error('Sign out failed: HTTP '+r.status);
  location.replace('/login');
 }catch(e){if(current===generation){status.textContent=e.message;await load();}}
});
load();
</script></body></html>`
