package server

import (
	"net/http"
	"strings"
)

const adminPage = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Remote Commander · Pair a device</title>
<style>
:root{color-scheme:dark;font-family:Inter,ui-sans-serif,system-ui,sans-serif;background:#0b1020;color:#e8ecf5}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px}
main{width:min(100%,880px);background:#121a2e;border:1px solid #26324b;border-radius:18px;padding:28px;box-shadow:0 24px 80px #0006}
h1{font-size:24px;margin:0 0 8px}p{color:#aab6ce;line-height:1.55}
label{display:block;font-size:13px;color:#b9c5da;margin:18px 0 7px}
input,select{width:100%;padding:12px;border-radius:9px;border:1px solid #34415d;background:#0c1427;color:#fff;font:inherit}
button{cursor:pointer;border:0;border-radius:9px;background:#6b8cff;color:#071126;padding:12px 16px;font-weight:700;margin-top:14px}
button.secondary{background:#273550;color:#e8ecf5}
#result{margin-top:24px;padding-top:22px;border-top:1px solid #2a3650}
#qr{display:block;width:256px;height:256px;max-width:100%;margin:14px auto;background:#fff;border-radius:8px}
code{display:block;overflow-wrap:anywhere;background:#0b1222;border:1px solid #2c3953;border-radius:8px;padding:12px;color:#dce5ff}
small{color:#94a3bd}a{color:#9eb4ff}#error{color:#ff9b9b}
</style>
</head>
<body><main>
<h1>Remote Commander</h1>
<p>Create a short-lived, one-time pairing QR code. Use an OAuth access token for the admin resource and admin:manage scope. Shared administrator tokens are for local development only. The token is not saved by this page.</p>
<!-- ADMIN_WEB_LOGIN -->
<form id="form">
<label for="admin-token">Administrator access token</label>
<input id="admin-token" type="password" autocomplete="off" placeholder="Optional administrator OAuth access token">
<button type="submit">Generate pairing QR</button>
<button id="refresh-devices" class="secondary" type="button">Refresh devices</button>
</form>
<p id="error" role="alert"></p>
<section aria-label="Devices"><h2>Devices</h2><p id="device-count">Enter admin token and refresh.</p><div id="device-list"></div></section>
<section aria-label="Account access">
<h2>Account access</h2>
<p>Grant only read access to an exact OAuth subject and device ID.</p>
<form id="grant-form">
<label for="grant-subject">OAuth subject</label>
<input id="grant-subject" required maxlength="255" autocomplete="off">
<label for="grant-device">Device ID</label>
<input id="grant-device" required maxlength="64" pattern="[a-zA-Z0-9][a-zA-Z0-9._\-]{0,63}" autocomplete="off">
<button type="submit" value="PUT">Grant read access</button>
<button type="submit" value="DELETE" class="secondary">Revoke read access</button>
</form>
<p id="grant-status" role="status"></p>
</section>
<section aria-label="Operation permissions">
<h2>Operation permissions</h2>
<p>Enter an exact OAuth subject and device ID. A base read grant is required. Capabilities are separate and deny by default.</p>
<form id="capability-form">
<label for="capability-subject">OAuth subject</label>
<input id="capability-subject" required maxlength="255" autocomplete="off">
<label for="capability-device">Device ID</label>
<input id="capability-device" required maxlength="64" pattern="[a-zA-Z0-9][a-zA-Z0-9._\-]{0,63}" autocomplete="off">
<label for="capability-kind">Operation</label>
<select id="capability-kind">
<option value="runtime:read">Runtime metrics (runtime:read)</option>
<option value="catalog:read">Shared directory metadata (catalog:read)</option>
<option value="file:read">Shared text file read (file:read)</option>
<option value="tree:read">Shared directory tree read and search (tree:read)</option>
<option value="file:create">Reviewed new text file (file:create)</option>
</select>
<button type="submit" value="GET" class="secondary">Check permissions</button>
<button type="submit" value="PUT">Grant operation</button>
<button type="submit" value="DELETE" class="secondary">Revoke operation</button>
</form>
<p id="capability-status" role="status"></p>
</section>
<section aria-label="Audit log">
<h2>Audit log</h2>
<button id="refresh-audit" class="secondary" type="button">Refresh audit</button>
<button id="next-audit" class="secondary" type="button" disabled>Older events</button>
<p id="audit-status" role="status"></p>
<div id="audit-list"></div>
</section>
<section aria-label="Approval review">
<h2>Approval review</h2>
<p>Use a separate authorized reviewer token. Runtime information and new text file approvals may be reviewed when explicitly enabled. Other operations remain disabled.</p>
<label for="review-token">Reviewer access token</label>
<input id="review-token" type="password" autocomplete="off">
<button id="refresh-review" type="button" class="secondary">Refresh approvals</button>
<p id="review-status" role="status"></p>
<div id="review-list"></div>
</section>
<section id="result" hidden>
<img id="qr" alt="Device pairing QR code">
<p id="expires"></p>
<label>One-time pairing token</label>
<code id="token"></code>
<button class="secondary" id="copy-token" type="button">Copy token</button>
<p><a id="pair-link" rel="noopener" target="_blank">Open pairing instructions</a></p>
<small>Scan this QR code on the device you want to pair. The QR opens a page that reveals the one-time token; the Agent then exchanges it for a unique device credential.</small>
</section>
</main>
<script nonce="__NONCE__">
const form=document.getElementById('form');
const errorBox=document.getElementById('error');
const result=document.getElementById('result');
const adminHeaders=()=>{const value=document.getElementById('admin-token').value.trim();return value?{Authorization:'Bearer '+value}:{};};
const adminLogout=document.getElementById('admin-logout');
if(adminLogout)adminLogout.addEventListener('click',async()=>{adminLogout.disabled=true;try{const r=await fetch('/admin/logout',{method:'POST',credentials:'same-origin'});if(!r.ok)throw new Error('Sign out failed: HTTP '+r.status);location.replace('/admin/login');}catch(e){errorBox.textContent=e.message;adminLogout.disabled=false;}});
form.addEventListener('submit',async event=>{
 event.preventDefault();errorBox.textContent='';result.hidden=true;
 const token=document.getElementById('admin-token').value.trim();
 try{
  const response=await fetch('/api/pairings',{method:'POST',headers:adminHeaders()});
  if(!response.ok)throw new Error('Pairing request failed: HTTP '+response.status);
  const data=await response.json();
  document.getElementById('qr').src=data.qr_png_data_url;
  document.getElementById('token').textContent=data.pairing_token;
  document.getElementById('expires').textContent='Expires: '+new Date(data.expires_at).toLocaleString();
  document.getElementById('pair-link').href=data.pairing_url;
  document.getElementById('pair-link').textContent=data.pairing_url;
  result.hidden=false;
 }catch(error){errorBox.textContent=error.message||'Request failed';}
});
async function refreshDevices(){
 const token=document.getElementById('admin-token').value.trim();
 const list=document.getElementById('device-list');
 list.replaceChildren();errorBox.textContent='';
 try{
  const response=await fetch('/api/devices',{headers:adminHeaders()});
  if(!response.ok)throw new Error('Device request failed: HTTP '+response.status);
  const devices=await response.json();
  document.getElementById('device-count').textContent=devices.length+' registered · '+devices.filter(d=>d.connected&&!d.revoked).length+' online';
  for(const device of devices){
   const panel=document.createElement('article');panel.style.cssText='border:1px solid #2c3953;border-radius:10px;padding:12px;margin:8px 0';
   const title=document.createElement('strong');title.textContent=device.name+' ('+device.id+')';
   const status=document.createElement('p');status.textContent=(device.revoked?'Revoked':device.connected?'Online':'Offline')+' · '+device.os+' / '+device.architecture;
   panel.append(title,status);
   if(!device.revoked){
    const button=document.createElement('button');button.className='secondary';button.textContent='Revoke device';
    button.addEventListener('click',async()=>{
     if(!window.confirm('Revoke '+device.id+'? This invalidates its credential.'))return;
     button.disabled=true;
     try{
      const result=await fetch('/api/devices/'+encodeURIComponent(device.id)+'/revoke',{method:'POST',headers:adminHeaders()});
      if(!result.ok)throw new Error('Revocation failed: HTTP '+result.status);
      await refreshDevices();
     }catch(e){errorBox.textContent=e.message;button.disabled=false;}
    });panel.append(button);
   }
   list.append(panel);
  }
 }catch(e){errorBox.textContent=e.message;document.getElementById('device-count').textContent='Unable to load devices';}
}
document.getElementById('refresh-devices').addEventListener('click',refreshDevices);
const grantForm=document.getElementById('grant-form');
const grantStatus=document.getElementById('grant-status');
grantForm.addEventListener('submit',async e=>{
 e.preventDefault();
 const method=e.submitter?.value;
 if(method!=='PUT' && method!=='DELETE')return;
 const subject=document.getElementById('grant-subject').value;
 const device_id=document.getElementById('grant-device').value;
 if(!window.confirm((method==='PUT'?'Grant':'Revoke')+' read access for '+subject+' on '+device_id+'?'))return;
 const buttons=grantForm.querySelectorAll('button');
 buttons.forEach(b=>b.disabled=true);grantStatus.textContent='Submitting…';
 try{
  const response=await fetch('/api/access-grants',{method,headers:{...adminHeaders(),'Content-Type':'application/json'},body:JSON.stringify({subject,device_id})});
  if(!response.ok)throw new Error('Request failed: HTTP '+response.status);
  grantStatus.textContent=method==='PUT'?'Read access granted.':'Read access revoked.';
 }catch(error){grantStatus.textContent=error.message;}
 finally{buttons.forEach(b=>b.disabled=false);}
});
const capabilityForm=document.getElementById('capability-form');
const capabilityStatus=document.getElementById('capability-status');
let capabilityVersion=0;
function invalidateCapability(){capabilityVersion++;capabilityStatus.textContent='';}
capabilityForm.addEventListener('input',invalidateCapability);
document.getElementById('admin-token').addEventListener('input',invalidateCapability);
grantForm.addEventListener('submit',invalidateCapability);
capabilityForm.addEventListener('submit',async e=>{
 e.preventDefault();
 const method=e.submitter?.value;
 if(!['GET','PUT','DELETE'].includes(method))return;
 const subject=document.getElementById('capability-subject').value;
 const device_id=document.getElementById('capability-device').value;
 const capability=document.getElementById('capability-kind').value;
 const token=document.getElementById('admin-token').value.trim();

 if(method!=='GET'&&!window.confirm((method==='PUT'?'Grant ':'Revoke ')+capability+' for '+subject+' on '+device_id+'?'))return;
 const version=++capabilityVersion;
 const controls=capabilityForm.querySelectorAll('button');
 controls.forEach(b=>b.disabled=true);
 capabilityStatus.textContent='Submitting…';
 const headers=adminHeaders();
 const endpoint='/api/capability-grants';
 const query=new URLSearchParams({subject,device_id});
 try{
  if(method!=='GET'){
   const change=await fetch(endpoint,{method,headers:{...headers,'Content-Type':'application/json'},body:JSON.stringify({subject,device_id,capability})});
   if(!change.ok)throw new Error('Change failed: HTTP '+change.status);
   if(version!==capabilityVersion)return;
  }
  const response=await fetch(endpoint+'?'+query,{headers});
  if(!response.ok)throw new Error((method==='GET'?'Lookup failed':'Change submitted; refresh failed')+': HTTP '+response.status);
  const state=await response.json();
  if(version!==capabilityVersion)return;
  capabilityStatus.textContent='Base device access: '+(state.device_read?'granted':'not granted')+' · Runtime: '+(state.capabilities.includes('runtime:read')?'granted':'not granted')+' · Catalog: '+(state.capabilities.includes('catalog:read')?'granted':'not granted');
 }catch(error){if(version===capabilityVersion)capabilityStatus.textContent=error.message||'Request failed';}
 finally{controls.forEach(b=>b.disabled=false);}
});
let auditCursor=null;
let auditBusy=false;
const auditList=document.getElementById('audit-list');
const auditStatus=document.getElementById('audit-status');
const auditNext=document.getElementById('next-audit');
async function loadAudit(older){
 if(auditBusy || (older && auditCursor===null))return;
 auditBusy=true;auditNext.disabled=true;
 if(!older){auditList.replaceChildren();auditCursor=null;}
 auditStatus.textContent='Loading…';
 try{
  const query=new URLSearchParams({limit:'50'});
  if(older)query.set('before',String(auditCursor));
  const response=await fetch('/api/audit?'+query,{headers:adminHeaders()});
  if(!response.ok)throw new Error('Audit request failed: HTTP '+response.status);
  const events=await response.json();
  for(const item of events){
   const row=document.createElement('article');row.style.cssText='border:1px solid #2c3953;border-radius:10px;padding:12px;margin:8px 0;overflow-wrap:anywhere';
   const title=document.createElement('strong');title.textContent=item.action+' · '+item.outcome;
   const detail=document.createElement('p');detail.textContent=[new Date(item.occurred_at).toLocaleString(),item.actor_kind,item.subject,item.device_id,item.target_subject].filter(Boolean).join(' · ');
   row.append(title,detail);auditList.append(row);
  }
  auditCursor=events.length===50?events[events.length-1].id:null;
  auditStatus.textContent=events.length?'Showing '+auditList.childElementCount+' events.':'No more events.';
 }catch(error){auditStatus.textContent=error.message;}
 finally{auditBusy=false;auditNext.disabled=auditCursor===null;}
}
document.getElementById('refresh-audit').addEventListener('click',()=>loadAudit(false));
auditNext.addEventListener('click',()=>loadAudit(true));
// Clear sensitive displayed data when the operator replaces the admin credential.
document.getElementById('admin-token').addEventListener('input',()=>{
 auditList.replaceChildren();auditCursor=null;auditNext.disabled=true;
 document.getElementById('device-list').replaceChildren();
 document.getElementById('device-count').textContent='Refresh devices.';
 result.hidden=true;document.getElementById('token').textContent='';
 document.getElementById('qr').removeAttribute('src');document.getElementById('pair-link').removeAttribute('href');document.getElementById('pair-link').textContent='';grantStatus.textContent='';auditStatus.textContent='';
});
const reviewInput=document.getElementById('review-token');
const reviewList=document.getElementById('review-list');
const reviewStatus=document.getElementById('review-status');
let reviewVersion=0;
reviewInput.addEventListener('input',()=>{reviewVersion++;reviewList.replaceChildren();reviewStatus.textContent='';});
document.getElementById('refresh-review').addEventListener('click',async()=>{
 const version=++reviewVersion;
 reviewList.replaceChildren();reviewStatus.textContent='Loading…';
 try{
  const response=await fetch('/api/approval-review?limit=50',{headers:{Authorization:'Bearer '+reviewInput.value.trim()}});
  if(!response.ok)throw new Error('Review request failed: HTTP '+response.status);
  const rows=await response.json();
  if(version!==reviewVersion)return;
  for(const item of rows){
   const panel=document.createElement('article');
   const title=document.createElement('strong');title.textContent=item.kind+' · '+item.state;
   const detail=document.createElement('p');detail.textContent=[item.device_id,item.subject,item.reviewer,new Date(item.expires_at).toLocaleString()].filter(Boolean).join(' · ');
   panel.append(title,detail);
   if(item.kind==='runtime.info'&&item.state==='pending'){
    const description=document.createElement('p');description.textContent='One system information read (OS, CPU, memory, system-volume and uptime counters when available). No commands, paths or writes.';
    panel.append(description);
    for(const allow of [true,false]){
     const button=document.createElement('button');button.type='button';button.textContent=allow?'Approve once':'Reject';
     button.addEventListener('click',async()=>{
      if(version!==reviewVersion)return;
      if(!confirm((allow?'Approve one system information read':'Reject system information read')+' for '+item.subject+' on '+item.device_id+'?'))return;
      button.disabled=true;
      try{
       const response=await fetch('/api/approval-review/decision',{method:'POST',headers:{Authorization:'Bearer '+reviewInput.value.trim(),'Content-Type':'application/json'},body:JSON.stringify({id:item.id,allow})});
       if(!response.ok)throw new Error('Decision failed: HTTP '+response.status);
       if(version===reviewVersion)document.getElementById('refresh-review').click();
      }catch(e){if(version===reviewVersion){reviewStatus.textContent=e.message;button.disabled=false;}}
     });
     panel.append(button);
    }
   }
   if(item.kind==='file.create'&&item.state==='pending'){
    const preview=document.createElement('button');preview.type='button';preview.textContent='Review exact file creation';
    preview.addEventListener('click',async()=>{
     if(version!==reviewVersion)return;
     preview.disabled=true;
     try{
      const response=await fetch('/api/approval-review/file-create?id='+encodeURIComponent(item.id),{headers:{Authorization:'Bearer '+reviewInput.value.trim()}});
      if(!response.ok)throw new Error('Preview unavailable: HTTP '+response.status);
      const draft=await response.json();if(version!==reviewVersion)return;
      const info=document.createElement('p');info.textContent='Create only (never overwrite): '+draft.name+' · '+draft.bytes+' bytes · SHA-256 '+draft.sha256;
      const pre=document.createElement('pre');pre.style.whiteSpace='pre-wrap';pre.style.overflowWrap='anywhere';pre.textContent=JSON.stringify(draft.text);
      panel.append(info,pre);
      for(const allow of [true,false]){
       const button=document.createElement('button');button.type='button';button.textContent=allow?'Approve exact text once':'Reject';
       button.addEventListener('click',async()=>{
        if(version!==reviewVersion)return;
        if(!confirm((allow?'Approve':'Reject')+' creation of '+draft.name+' on '+item.device_id+' with the exact displayed text?'))return;
        button.disabled=true;
        try{
         const result=await fetch('/api/approval-review/file-create',{method:'POST',headers:{Authorization:'Bearer '+reviewInput.value.trim(),'Content-Type':'application/json'},body:JSON.stringify({id:item.id,fingerprint:draft.fingerprint,allow})});
         if(!result.ok)throw new Error('Decision failed: HTTP '+result.status);
         if(version===reviewVersion)document.getElementById('refresh-review').click();
        }catch(e){if(version===reviewVersion){reviewStatus.textContent=e.message;button.disabled=false;}}
       });panel.append(button);
      }
     }catch(e){if(version===reviewVersion){reviewStatus.textContent=e.message;preview.disabled=false;}}
    });panel.append(preview);
   }
   reviewList.append(panel);
  }
  reviewStatus.textContent=rows.length+' approvals';
 }catch(e){if(version===reviewVersion)reviewStatus.textContent=e.message;}
});
document.getElementById('copy-token').addEventListener('click',async()=>{
 const token=document.getElementById('token').textContent;
 try{await navigator.clipboard.writeText(token);}catch{window.prompt('Copy pairing token',token);}
});
</script>
</body></html>`

const pairPage = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Remote Commander · Device pairing</title>
<style>
:root{color-scheme:dark;font-family:Inter,ui-sans-serif,system-ui,sans-serif;background:#0b1020;color:#e8ecf5}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px}
main{width:min(100%,600px);background:#121a2e;border:1px solid #26324b;border-radius:18px;padding:28px}
h1{font-size:24px;margin:0 0 8px}p{color:#aab6ce;line-height:1.55}
code,pre{display:block;overflow-wrap:anywhere;white-space:pre-wrap;background:#0b1222;border:1px solid #2c3953;border-radius:8px;padding:12px;color:#dce5ff}
button{cursor:pointer;border:0;border-radius:9px;background:#6b8cff;color:#071126;padding:12px 16px;font-weight:700;margin-top:12px}
label{display:block;font-size:13px;color:#b9c5da;margin:16px 0 7px}
input{width:100%;padding:12px;border-radius:9px;border:1px solid #34415d;background:#0c1427;color:#fff;font:inherit}
#error{color:#ff9b9b}
</style>
</head>
<body><main>
<h1>Pair this device</h1>
<p>This short-lived token is used once to register a Remote Commander Agent. It is not sent to this page's server in the URL; it is read locally from the URL fragment.</p>
<div id="error" role="alert"></div>
<section id="pairing" hidden>
<label>One-time pairing token</label>
<code id="token"></code>
<button id="copy" type="button">Copy pairing token</button>
<label for="device-id">Device ID</label>
<input id="device-id" value="my-device" maxlength="64">
<label for="device-name">Device name</label>
<input id="device-name" value="My Device" maxlength="128">
<p>On the target computer, open PowerShell and run the following after downloading/building the Agent:</p>
<pre id="command"></pre>
<button id="copy-command" type="button">Copy PowerShell command</button>
<p>For production, run the signed Agent executable rather than <code>go run</code>.</p>
</section>
</main>
<script nonce="__NONCE__">
const params=new URLSearchParams(location.hash.slice(1));
const pairingToken=params.get('token')||'';
const error=document.getElementById('error');
const section=document.getElementById('pairing');
if(pairingToken.length<32){error.textContent='This pairing link is missing or invalid. Generate a new QR code from the admin page.';}
else{
 document.getElementById('token').textContent=pairingToken;
 section.hidden=false;
 history.replaceState(null,'',location.pathname+location.search);
 document.getElementById('command').textContent=command();
}
function command(){
 const server=location.origin;
 const id=document.getElementById('device-id').value.trim();
 const name=document.getElementById('device-name').value.trim();
 const quote=value=>"'"+value.replace(/'/g,"''")+"'";
 return [
  "$env:SERVER_URL = "+quote(server),
  "$env:DEVICE_ID = "+quote(id),
  "$env:DEVICE_NAME = "+quote(name),
  "$env:PAIRING_TOKEN = "+quote(pairingToken),
  ".\\remote-commander-agent.exe"
 ].join("\n");
}
document.getElementById('copy').addEventListener('click',async()=>{
 try{await navigator.clipboard.writeText(pairingToken);}catch{window.prompt('Copy pairing token',pairingToken);}
});
document.getElementById('copy-command').addEventListener('click',async()=>{
 const value=command();document.getElementById('command').textContent=value;
 try{await navigator.clipboard.writeText(value);}catch{window.prompt('Copy PowerShell command',value);}
});
document.getElementById('device-id').addEventListener('input',()=>document.getElementById('command').textContent=command());
document.getElementById('device-name').addEventListener('input',()=>document.getElementById('command').textContent=command());
</script>
</body></html>`

func (s *Server) handleAdminPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	page:=adminPage
	if s.cfg.AdminWebClientID!="" {
		page=strings.Replace(page,"<!-- ADMIN_WEB_LOGIN -->",`<p><a href="/admin/login">Sign in as administrator</a> · <button id="admin-logout" type="button" class="secondary">Sign out administrator</button></p>`,1)
	}
	servePairingHTML(w,page)
}

func (s *Server) handlePairPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	servePairingHTML(w, pairPage)
}

func servePairingHTML(w http.ResponseWriter, page string) {
	nonce, err := newSecret()
	if err != nil {
		http.Error(w, "unable to render page", http.StatusInternalServerError)
		return
	}
	page = strings.ReplaceAll(page, "__NONCE__", nonce)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
	w.Header().Set("X-Frame-Options", "DENY")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(page))
}
