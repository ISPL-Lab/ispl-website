// ISPL CMS V0.2 Hotfix02-E14C — Dashboard single-file, Staging-only USB auth acceptance build.
// No Cloudflare Access JWT validation in this build. Do not expose as production CMS.
const json=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{'content-type':'application/json; charset=utf-8','cache-control':'no-store','x-content-type-options':'nosniff'}});
const fail=(message,status)=>json({error:message},status);
const encoder=new TextEncoder();
const hex=bytes=>Array.from(new Uint8Array(bytes),x=>x.toString(16).padStart(2,'0')).join('');
async function sha(text){return hex(await crypto.subtle.digest('SHA-256',encoder.encode(text)));}
function cookies(request){return Object.fromEntries((request.headers.get('cookie')||'').split(';').map(x=>x.trim().split('=').map(decodeURIComponent)).filter(x=>x.length===2));}
const COOKIE='__Host-ispl_session';
const authHeaders={'cache-control':'no-store','x-content-type-options':'nosniff','referrer-policy':'no-referrer','x-frame-options':'DENY','content-security-policy':"default-src 'self'; script-src 'self'; connect-src 'self' http://127.0.0.1:18766; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"};
function response(body,status=200,headers={}){return new Response(body,{status,headers:{...authHeaders,...headers}});}
function authFail(){return fail('請先登入',401);}
async function session(request,env){const token=cookies(request)[COOKIE];if(!token||!/^[a-f0-9]{64}$/.test(token))return null;const id=await sha(token);const row=await env.DB.prepare('SELECT actor,csrf,expires_at FROM admin_sessions WHERE id=?').bind(id).first();if(!row||row.expires_at<=Date.now())return null;return row;}
function originOk(request){const origin=request.headers.get('origin');return origin===new URL(request.url).origin;}
function clearCookie(){return COOKIE+'=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0';}
const loginHTML=`<!doctype html><html lang="zh-Hant"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>ISPL USB 授權登入</title><style>body{font-family:system-ui;background:#f4f7fb;color:#0a2d5c;display:grid;place-items:center;min-height:90vh}.box{background:white;border:1px solid #d9dde7;border-radius:14px;padding:30px;width:min(430px,85vw)}button,input{width:100%;box-sizing:border-box;padding:12px;margin:10px 0;border-radius:8px;border:1px solid #d9dde7}button{background:#0a2d5c;color:white}#msg{white-space:pre-wrap}</style><div class="box"><h2>ISPL Teaching CMS</h2><p>USB 插入 → 簽章驗證 → 拔出 → 登入</p><label>管理員 Email<input id="email" type="email" autocomplete="username"></label><button id="go">開始 USB 授權</button><p id="msg" role="status">請先啟動本機 ISPL Key Agent。</p></div><script src="/usb-login.js"></script></html>`;
const rnd=()=>Array.from(crypto.getRandomValues(new Uint8Array(32)),x=>x.toString(16).padStart(2,'0')).join('');
const validEmail=e=>typeof e==='string'&&e.length<=254&&/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(e);
async function usbStart(request,env){
 if(!originOk(request))return fail('Origin 不符',403);
 const ip=request.headers.get('cf-connecting-ip')||'unknown',now=Date.now(),ipkey=await sha(ip+'|'+(env.LOGIN_PEPPER||''));
 const attempt=await env.DB.prepare('SELECT count,reset_at FROM login_attempts WHERE id=?').bind(ipkey).first();
 if(attempt&&attempt.reset_at>now&&attempt.count>=10)return fail('登入嘗試過多',429);
 const data=await request.json().catch(()=>({})),email=String(data.email||'').trim().toLowerCase();
 if(!validEmail(email))return fail('Email 格式錯誤',400);
 const key=await env.DB.prepare('SELECT credential_id FROM admin_usb_keys WHERE actor=? AND revoked_at IS NULL LIMIT 1').bind(email).first();
 if(!key)return fail('未授權的管理員',401);
 const id=crypto.randomUUID(),challenge=rnd();
 await env.DB.prepare('INSERT INTO usb_challenges(id,actor,challenge,ip_hash,expires_at,state) VALUES(?,?,?,?,?,?)').bind(id,email,challenge,ipkey,now+120000,'pending').run();
 return json({id,challenge,origin:new URL(request.url).origin,expires_at:now+120000});
}
async function usbPrepare(request,env){
 if(!originOk(request))return fail('Origin 不符',403);
 const d=await request.json().catch(()=>({}));
 if(typeof d.id!=='string'||typeof d.signature!=='string'||typeof d.credential_id!=='string')return fail('授權資料無效',400);
 const row=await env.DB.prepare('SELECT * FROM usb_challenges WHERE id=?').bind(d.id).first();
 if(!row||row.state!=='pending'||row.expires_at<=Date.now())return fail('授權已過期',401);
 const ipkey=await sha((request.headers.get('cf-connecting-ip')||'unknown')+'|'+(env.LOGIN_PEPPER||''));
 if(ipkey!==row.ip_hash)return fail('來源不符',403);
 const cred=await env.DB.prepare('SELECT public_jwk FROM admin_usb_keys WHERE actor=? AND credential_id=? AND revoked_at IS NULL').bind(row.actor,d.credential_id).first();
 if(!cred)return fail('金鑰未註冊',401);
 let verified=false;
 try{
  const pub=await crypto.subtle.importKey('jwk',JSON.parse(cred.public_jwk),{name:'ECDSA',namedCurve:'P-256'},false,['verify']);
  const bytes=Uint8Array.from(atob(d.signature),c=>c.charCodeAt(0));
  const message=encoder.encode('ISPL-USB-AUTH-V1\n'+row.id+'\n'+row.challenge+'\n'+new URL(request.url).origin);
  verified=await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},pub,bytes,message);
 }catch{}
 if(!verified){await env.DB.prepare('INSERT INTO login_attempts(id,count,reset_at) VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET count=CASE WHEN reset_at<? THEN 1 ELSE count+1 END,reset_at=CASE WHEN reset_at<? THEN ? ELSE reset_at END').bind(ipkey,1,Date.now()+900000,Date.now(),Date.now(),Date.now()+900000).run();return fail('金鑰簽章錯誤',401);}
 const updated=await env.DB.prepare("UPDATE usb_challenges SET state='signed',credential_id=? WHERE id=? AND state='pending' AND expires_at>?").bind(d.credential_id,row.id,Date.now()).run();
 if(updated.meta.changes!==1)return fail('授權狀態已改變',409);
 return json({ok:true,stage:'remove_usb'});
}
async function usbFinish(request,env){
 if(!originOk(request))return fail('Origin 不符',403);
 const d=await request.json().catch(()=>({}));
 if(typeof d.id!=='string')return fail('無效授權',400);
 const row=await env.DB.prepare('SELECT * FROM usb_challenges WHERE id=?').bind(d.id).first();
 if(!row||row.state!=='signed'||row.expires_at<=Date.now())return fail('授權逾時',401);
 const ipkey=await sha((request.headers.get('cf-connecting-ip')||'unknown')+'|'+(env.LOGIN_PEPPER||''));
 if(row.ip_hash!==ipkey)return fail('來源不符',403);
  // The local Agent releases this pre-signed receipt only after observing drive removal.
  // Cryptographically authenticates the receipt, NOT physical hardware removal.
  if(typeof d.removal_receipt!=='string'||!/^[A-Za-z0-9+/]{86}==$/.test(d.removal_receipt))return fail('拔除回執格式無效',400);
  const cred=await env.DB.prepare('SELECT public_jwk FROM admin_usb_keys WHERE actor=? AND credential_id=? AND revoked_at IS NULL').bind(row.actor,row.credential_id).first();
  if(!cred)return fail('金鑰未註冊或已撤銷',401);
  let receiptVerified=false;
  try {
   const pub=await crypto.subtle.importKey('jwk',JSON.parse(cred.public_jwk),{name:'ECDSA',namedCurve:'P-256'},false,['verify']);
   const signature=Uint8Array.from(atob(d.removal_receipt),c=>c.charCodeAt(0));
   const message=encoder.encode('ISPL-USB-REMOVAL-V1\n'+row.id+'\n'+row.challenge+'\n'+row.credential_id+'\n'+new URL(request.url).origin);
   receiptVerified=await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},pub,signature,message);
  }catch{}
  if(!receiptVerified)return fail('拔除回執簽章無效',401);
 const done=await env.DB.prepare("UPDATE usb_challenges SET state='used' WHERE id=? AND state='signed' AND expires_at>?").bind(row.id,Date.now()).run();
 if(done.meta.changes!==1)return fail('授權已使用',409);
 const token=rnd(),csrf=rnd();
 await env.DB.prepare('INSERT INTO admin_sessions(id,actor,csrf,expires_at) VALUES(?,?,?,?)').bind(await sha(token),row.actor,csrf,Date.now()+28800000).run();
 await env.DB.prepare('INSERT INTO audit_log(actor,action,detail) VALUES(?,?,?)').bind(row.actor,'auth.usb.login',row.credential_id).run();
 return response(JSON.stringify({ok:true}),200,{'content-type':'application/json','set-cookie':COOKIE+'='+token+'; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=28800'});
}

const loginJS="// ISPL CMS V0.2 Hotfix02-E13F.2 — Staging only\nconst msg=document.getElementById('msg');\nconst button=document.getElementById('go');\nconst wait=ms=>new Promise(resolve=>setTimeout(resolve,ms));\nconst AGENT='http://127.0.0.1:18766';\nasync function requestJson(url,data,credentials,timeoutMs=12000){\n const ctrl=new AbortController();const timer=setTimeout(()=>ctrl.abort(),timeoutMs);\n try{\n  const r=await fetch(url,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(data),credentials,signal:ctrl.signal,cache:'no-store'});\n  const j=await r.json().catch(()=>({}));if(!r.ok)throw Error(j.error||('HTTP '+r.status));return j;\n }catch(e){if(e.name==='AbortError')throw Error('請求逾時，請檢查本機 Agent 或網路連線');throw e;}finally{clearTimeout(timer);}\n}\nconst post=(path,data)=>requestJson(path,data,'same-origin');\nconst agent=(path,data)=>requestJson(AGENT+path,data,'omit');\nbutton.addEventListener('click',async()=>{\n if(button.disabled)return;button.disabled=true;\n try{\n  const email=document.getElementById('email').value.trim();\n  msg.textContent='正在建立一次性授權挑戰……';\n  const challenge=await post('/auth/usb/start',{email});\n  if(typeof challenge.id!=='string'||typeof challenge.challenge!=='string'||!Number.isSafeInteger(challenge.expires_at))throw Error('伺服器挑戰資料格式錯誤');\n  msg.textContent='請插入 USB 金鑰（本機 Agent 必須已啟動）';\n  let signed;\n  while(Date.now()<challenge.expires_at-1000){\n   try{signed=await agent('/sign',challenge);break;}\n   catch(e){if(!/未插入|尚未找到/.test(e.message))throw e;await wait(1000);}\n  }\n  if(!signed||!signed.signature||!signed.credential_id)throw Error('等待 USB 簽章逾時');\n  await post('/auth/usb/prepare',{id:challenge.id,signature:signed.signature,credential_id:signed.credential_id});\n  msg.textContent='簽章已驗證，請拔出 USB 金鑰以完成授權。';\n  let receipt;\n  while(Date.now()<challenge.expires_at-1000){\n   const result=await agent('/removal',{id:challenge.id,credential_id:signed.credential_id});\n   if(result.removed){receipt=result.receipt;break;}\n   await wait(1000);\n  }\n  if(typeof receipt!=='string'||!receipt)throw Error('等待 USB 拔除逾時，請重新開始授權');\n  await post('/auth/usb/finish',{id:challenge.id,removal_receipt:receipt});\n  msg.textContent='授權成功，正在進入 CMS……';location.assign('/admin');\n }catch(e){msg.textContent='授權失敗：'+(e instanceof Error?e.message:String(e));}\n finally{button.disabled=false;}\n});\n";

const homeHTML=`<!doctype html><html lang="zh-Hant"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>ISPL CMS Staging 驗收</title><style>body{font-family:system-ui;max-width:650px;margin:4rem auto;padding:1rem;color:#0a2d5c}button{padding:.7rem 1rem}code{background:#eee;padding:.2rem}</style><h1>ISPL CMS Staging</h1><p>USB 授權工作階段已建立。USB 授權已完成。<a href='/admin'>進入 CMS 管理後台</a>，或直接開啟課程與教材管理。</p><p id="who">正在確認工作階段…</p><button id="logout">登出</button><script src="/staging-home.js"></script></html>`;
const homeJS=`(async()=>{const who=document.getElementById('who');try{const r=await fetch('/api/session',{credentials:'same-origin',cache:'no-store'});if(!r.ok)throw Error('工作階段失效');const s=await r.json();who.textContent='管理員：'+s.actor+'（Staging）';document.getElementById('logout').onclick=async()=>{const out=await fetch('/auth/logout',{method:'POST',headers:{'x-csrf-token':s.csrf},credentials:'same-origin'});if(out.ok)location.assign('/login');else who.textContent='登出失敗';};}catch(e){who.textContent=e.message;}})();`;
const adminHTML="<!doctype html><html lang=\"zh-Hant\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>ISPL CMS 管理後台</title><link rel=\"stylesheet\" href=\"/admin.css\"></head><body><header><h1>ISPL Teaching CMS</h1><p>Staging · E15-B01</p></header><main><section><h2>工作階段</h2><p id=\"actor\">正在驗證登入狀態…</p><button id=\"logout\" disabled>安全登出</button></section><section><h2>系統狀態</h2><p id=\"health\">正在檢查…</p></section><section><h2>管理功能</h2><p><a href=\"/admin/courses\">課程管理：檢視現有課程</a></p><p><a href=\"/admin/materials\">教材管理：新增、編輯、審核</a></p><p>GitHub 發布：E15-B04 待開發</p></section><a href=\"/\">返回驗收首頁</a></main><script src=\"/admin.js\"></script></body></html>";
const adminCSS="body{margin:0;background:#f4f7fb;color:#0a2d5c;font-family:system-ui,sans-serif}header{background:#0a2d5c;color:white;padding:1.5rem}main{max-width:900px;margin:2rem auto;padding:0 1rem;display:grid;gap:1rem}section{background:white;border:1px solid #d9dde7;border-radius:12px;padding:1.5rem}button{background:#0a2d5c;color:white;border:0;border-radius:8px;padding:.7rem 1rem}button:disabled{opacity:.5}a{color:#2563eb}";
const adminJS="(async()=>{'use strict';const a=document.getElementById('actor'),h=document.getElementById('health'),b=document.getElementById('logout');try{const r=await fetch('/api/session',{credentials:'same-origin',cache:'no-store'});if(!r.ok){location.replace('/login');return;}const s=await r.json();if(typeof s.actor!=='string'||typeof s.csrf!=='string')throw Error('工作階段資料格式錯誤');a.textContent='管理員：'+s.actor;b.disabled=false;b.onclick=async()=>{b.disabled=true;try{const o=await fetch('/auth/logout',{method:'POST',headers:{'x-csrf-token':s.csrf},credentials:'same-origin'});if(!o.ok)throw Error('登出失敗');location.replace('/login');}catch(e){a.textContent=e.message;b.disabled=false;}};const x=await fetch('/health',{cache:'no-store'});if(!x.ok)throw Error('狀態讀取失敗');const d=await x.json();h.textContent='D1：'+d.database+'；課程數：'+d.courses+'；環境：Staging';}catch(e){h.textContent='狀態檢查失敗：'+e.message;}})();";
const coursesHTML="<!doctype html><html lang=\"zh-Hant\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>ISPL 課程管理</title><link rel=\"stylesheet\" href=\"/admin.css\"></head><body><header><h1>ISPL CMS 課程管理</h1><p>Staging · 新增課程，不刪除既有課程</p></header><main><section><h2>新增課程</h2><form id=\"create-course\"><label>課程名稱（必填）<input name=\"title\" required maxlength=\"120\"></label><p><label>課程識別碼 slug（英數與連字號，必填）<input name=\"slug\" required maxlength=\"80\" pattern=\"[a-z0-9]+(-[a-z0-9]+)*\" placeholder=\"new-course\"></label></p><p><label>課程說明<textarea name=\"description\" maxlength=\"2000\" rows=\"3\"></textarea></label></p><button type=\"submit\">新增課程</button></form><p id=\"create-result\" role=\"status\"></p></section><section><h2>既有課程</h2><p>既有課程長期保留，不提供刪除功能。</p><p id=\"status\" role=\"status\">讀取中…</p><div id=\"items\"></div></section><p><a href=\"/admin\">返回管理首頁</a></p></main><script src=\"/admin-courses.js\"></script></body></html>";
const coursesJS="(async()=>{'use strict';const status=document.getElementById('status'),root=document.getElementById('items'),form=document.getElementById('create-course'),message=document.getElementById('create-result');let csrf='';try{const auth=await fetch('/api/session',{credentials:'same-origin',cache:'no-store'});if(!auth.ok){location.replace('/login');return;}csrf=(await auth.json()).csrf;if(typeof csrf!=='string'||!csrf)throw Error('無法取得工作階段 CSRF');async function refresh(){const r=await fetch('/api/admin/courses',{credentials:'same-origin',cache:'no-store'});const d=await r.json();if(!r.ok)throw Error(d.error||'課程讀取失敗');status.textContent='目前顯示 '+d.courses.length+' 筆課程';const table=document.createElement('table');table.style.width='100%';const tr=document.createElement('tr');for(const c of ['id','title','slug','description','active','updated_at']){const th=document.createElement('th');th.textContent=c;tr.append(th);}table.append(tr);for(const item of d.courses){const row=document.createElement('tr');for(const c of ['id','title','slug','description','active','updated_at']){const td=document.createElement('td');td.textContent=item[c]==null?'—':String(item[c]);td.style.padding='.5rem';row.append(td);}table.append(row);}root.replaceChildren(table);}await refresh();form.addEventListener('submit',async e=>{e.preventDefault();const button=form.querySelector('button');button.disabled=true;message.textContent='新增中…';try{const values=Object.fromEntries(new FormData(form));const r=await fetch('/api/admin/courses',{method:'POST',credentials:'same-origin',cache:'no-store',headers:{'content-type':'application/json','x-csrf-token':csrf},body:JSON.stringify(values)});const d=await r.json();if(!r.ok)throw Error(d.error||'新增失敗');message.textContent='新增成功：'+d.course.title;form.reset();await refresh();}catch(err){message.textContent='新增失敗：'+err.message;}finally{button.disabled=false;}});}catch(e){status.textContent='讀取失敗：'+e.message;form.querySelector('button').disabled=true;}})();";
const materialsHTML="<!doctype html><html lang=\"zh-Hant\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>ISPL 教材管理</title><link rel=\"stylesheet\" href=\"/admin.css\"></head><body><header><h1>ISPL CMS 教材管理</h1><p>Staging · 保留教材、不提供刪除</p></header><main><section><h2>新增教材</h2><form id=\"material-form\"><p><label>所屬課程 <select name=\"course_id\" required></select></label></p><p><label>單元 <input name=\"unit\" required maxlength=\"100\" placeholder=\"CH01\"></label></p><p><label>教材名稱 <input name=\"title\" required maxlength=\"160\"></label></p><p><label>檔案名稱 <input name=\"filename\" required maxlength=\"255\" placeholder=\"chapter-01.pdf\"></label></p><p><label>版本 <input name=\"version\" required maxlength=\"40\" value=\"v1\"></label></p><p><label>Google Drive 連結 <input name=\"drive_url\" type=\"url\" required size=\"55\" placeholder=\"https://drive.google.com/file/d/.../view\"></label></p><p><label>狀態 <select name=\"status\"><option value=\"draft\">草稿</option><option value=\"published\">已發布</option><option value=\"review\">待審核</option></select></label></p><button type=\"submit\">新增教材</button></form><p id=\"result\" role=\"status\"></p></section><section><h2>教材清單</h2><p><label>篩選課程 <select id=\"filter\"><option value=\"\">全部課程</option></select></label></p><p id=\"status\" role=\"status\">讀取中…</p><div id=\"items\"></div></section><section><h2>GitHub 教材發布預覽（唯讀）</h2><p>比較 D1 已發布教材與 GitHub Staging。只顯示差異，不寫入 GitHub 或 D1。</p><button id=\"publish-preview\" type=\"button\">檢查發布差異</button><p><button id=\"publish-preflight\" type=\"button\">執行發布安全預檢（不寫入）</button></p><p id=\"publish-preflight-status\" role=\"status\" aria-live=\"polite\">尚未預檢</p><div id=\"publish-commit-panel\"><h3>GitHub Staging 發布確認</h3><p>僅新增已發布教材，保留原有教材。衝突時不可發布。</p><button id=\"publish-sha\" type=\"button\">取得 GitHub 最新 SHA</button><p id=\"publish-sha-status\" role=\"status\">尚未取得</p><button id=\"publish-commit\" type=\"button\" disabled>確認發布至 Staging</button><p id=\"publish-commit-status\" role=\"status\" aria-live=\"polite\">發布功能尚未啟用</p></div><p id=\"publish-preview-status\" role=\"status\" aria-live=\"polite\">尚未檢查</p><div id=\"publish-preview-results\"></div></section><p><a href=\"/admin\">返回管理首頁</a></p></main><script src=\"/admin-materials.js\"></script></body></html>";
const materialsJS="(async()=>{'use strict';const $=id=>document.getElementById(id),form=$('material-form'),status=$('status'),result=$('result'),items=$('items'),filter=$('filter'),courseSelect=form.elements.course_id;let csrf='';const get=async url=>{const r=await fetch(url,{credentials:'same-origin',cache:'no-store'});const d=await r.json();if(!r.ok)throw Error(d.error||'讀取失敗');return d;};try{const auth=await fetch('/api/session',{credentials:'same-origin',cache:'no-store'});if(!auth.ok){location.replace('/login');return;}csrf=(await auth.json()).csrf;const courses=(await get('/api/admin/courses')).courses;for(const c of courses){for(const sel of [courseSelect,filter]){const opt=document.createElement('option');opt.value=c.id;opt.textContent=c.title+' ('+c.slug+')';sel.append(opt);}}async function refresh(){const q=filter.value?'?course_id='+encodeURIComponent(filter.value):'';const data=await get('/api/admin/materials'+q);status.textContent='目前顯示 '+data.materials.length+' 筆教材';const table=document.createElement('table');table.style.width='100%';const fields=['course_title','unit','title','filename','version','drive_url','status','updated_at'];const head=document.createElement('tr');for(const key of fields){const th=document.createElement('th');th.textContent=key;head.append(th);}table.append(head);for(const m of data.materials){const tr=document.createElement('tr');for(const key of fields){const td=document.createElement('td');td.style.padding='.5rem';if(key==='drive_url'){const a=document.createElement('a');a.href=m.drive_url;a.textContent='開啟';a.target='_blank';a.rel='noopener noreferrer';td.append(a);}else td.textContent=String(m[key]??'');tr.append(td);}table.append(tr);const actions=document.createElement('td');const edit=document.createElement('button');edit.textContent='編輯／變更狀態';edit.type='button';edit.addEventListener('click',async()=>{const title=prompt('教材名稱',m.title);if(title===null)return;const version=prompt('教材版本',m.version);if(version===null)return;const state=prompt('狀態：draft / review / published',m.status);if(state===null)return;const drive=prompt('Google Drive 連結',m.drive_url);if(drive===null)return;try{const r=await fetch('/api/admin/materials/'+encodeURIComponent(m.id),{method:'PATCH',credentials:'same-origin',headers:{'content-type':'application/json','x-csrf-token':csrf},body:JSON.stringify({title,version,status:state,drive_url:drive})});const d=await r.json();if(!r.ok)throw Error(d.error||'修改失敗');result.textContent='教材更新成功';await refresh();}catch(e){result.textContent='更新失敗：'+e.message;}});actions.append(edit);tr.append(actions);}items.replaceChildren(table);}let publishSha='',publishSafe=false,publishWriteEnabled=false;const shaBtn=$('publish-sha'),shaStatus=$('publish-sha-status'),commitBtn=$('publish-commit'),commitStatus=$('publish-commit-status');const updatePublish=()=>{commitBtn.disabled=!(publishSha&&publishSafe&&publishWriteEnabled);};shaBtn.addEventListener('click',async()=>{shaBtn.disabled=true;publishSha='';updatePublish();shaStatus.textContent='正在讀取 GitHub SHA…';try{const d=await get('/api/admin/publish/sha');publishSha=d.sha||'';publishWriteEnabled=d.write_enabled===true;shaStatus.textContent=publishWriteEnabled?'Staging SHA：'+publishSha+'；寫入權限：已啟用':(d.reason||'GitHub 寫入權限：關閉');updatePublish();}catch(e){shaStatus.textContent='SHA 取得失敗：'+e.message;}finally{shaBtn.disabled=false;}});commitBtn.addEventListener('click',async()=>{if(!publishSha||!publishSafe||!publishWriteEnabled)return;if(!confirm('確認僅發布無衝突教材至 GitHub ispl-cms-staging？'))return;const phrase=prompt('請輸入 PUBLISH-ISPL-STAGING 確認發布');if(phrase!=='PUBLISH-ISPL-STAGING')return;commitBtn.disabled=true;commitStatus.textContent='正在發布…';try{const r=await fetch('/api/admin/publish/commit',{method:'POST',credentials:'same-origin',headers:{'content-type':'application/json','x-csrf-token':csrf},body:JSON.stringify({confirm:phrase,expected_sha:publishSha})});const d=await r.json();if(!r.ok)throw Error(d.error||'發布失敗');commitStatus.textContent='發布完成；新增 '+d.added+' 筆；Commit：'+(d.commit||'無變更');publishSha='';publishSafe=false;}catch(e){commitStatus.textContent='發布失敗：'+e.message;}finally{updatePublish();}});const preflightBtn=$('publish-preflight'),preflightStatus=$('publish-preflight-status');preflightBtn.addEventListener('click',async()=>{if(!confirm('確認執行 Staging 唯讀安全預檢？此操作不會修改 GitHub 或 D1。'))return;preflightBtn.disabled=true;preflightStatus.textContent='安全預檢中…';try{const r=await fetch('/api/admin/publish/preflight',{method:'POST',credentials:'same-origin',headers:{'content-type':'application/json','x-csrf-token':csrf},body:JSON.stringify({confirm:'ISPL-STAGING-PREFLIGHT'})});const d=await r.json();if(!r.ok)throw Error(d.error||'預檢失敗');publishSafe=d.blocked===false&&d.add>0;updatePublish();preflightStatus.textContent=(d.blocked?'禁止發布：':'預檢通過：')+d.reason+'；新增 '+d.add+'，一致 '+d.keep+'，衝突 '+d.conflict+'，GitHub 重複 '+d.duplicate_existing+'。實際寫入：關閉。';}catch(e){preflightStatus.textContent='安全預檢失敗：'+e.message;}finally{preflightBtn.disabled=false;}});const previewBtn=$('publish-preview'),previewStatus=$('publish-preview-status'),previewResults=$('publish-preview-results');previewBtn.addEventListener('click',async()=>{previewBtn.disabled=true;previewStatus.textContent='正在讀取 GitHub 與 D1…';previewResults.replaceChildren();try{const d=await get('/api/admin/publish/preview');if(d.read_only!==true||!Array.isArray(d.results)||!d.summary)throw Error('預覽資料格式錯誤');previewStatus.textContent='GitHub 原有：'+d.github_existing+' 筆；D1 已發布：'+d.d1_published+' 筆；原有保留：'+d.preserved_existing+' 筆；待新增：'+d.summary.add+' 筆；一致：'+d.summary.keep+' 筆；衝突：'+d.summary.conflict+' 筆。';if(!d.results.length){const p=document.createElement('p');p.textContent='目前沒有待比較的已發布教材。';previewResults.append(p);}else{const table=document.createElement('table');table.style.width='100%';const head=document.createElement('tr');for(const name of ['比對結果','課程','單元','教材','版本','說明']){const th=document.createElement('th');th.textContent=name;head.append(th);}table.append(head);const names={add:'待新增',keep:'一致保留',conflict:'衝突／需人工確認'};for(const item of d.results){const tr=document.createElement('tr');for(const value of [names[item.action]||item.action,item.proposed?.course||'',item.proposed?.unit||'',item.proposed?.title||item.proposed?.filename||'',item.proposed?.version||'',item.reason||'']){const td=document.createElement('td');td.textContent=String(value);td.style.padding='.5rem';tr.append(td);}table.append(tr);}previewResults.append(table);}}catch(e){previewStatus.textContent='發布預覽失敗：'+e.message;}finally{previewBtn.disabled=false;}});filter.addEventListener('change',()=>refresh().catch(e=>status.textContent=e.message));await refresh();form.addEventListener('submit',async e=>{e.preventDefault();const btn=form.querySelector('button');btn.disabled=true;try{const body=Object.fromEntries(new FormData(form));const r=await fetch('/api/admin/materials',{method:'POST',credentials:'same-origin',headers:{'content-type':'application/json','x-csrf-token':csrf},body:JSON.stringify(body)});const d=await r.json();if(!r.ok)throw Error(d.error||'新增失敗');result.textContent='新增成功：'+d.material.title;form.reset();await refresh();}catch(e){result.textContent='新增失敗：'+e.message;}finally{btn.disabled=false;}});}catch(e){status.textContent='初始化失敗：'+e.message;form.querySelector('button').disabled=true;}})();";
const EXPECTED_ORIGIN='https://ispl-cms-staging.karlyu.workers.dev';
export default {async fetch(request,env){
 const url=new URL(request.url),p=url.pathname,m=request.method;
 if(url.origin!==EXPECTED_ORIGIN)return fail('非 Staging 網域',403);
 if(!env.DB||!env.LOGIN_PEPPER)return fail('缺少 DB 或 LOGIN_PEPPER 設定',503);
 try{
  if(p==='/health'&&m==='GET'){
   const r=await env.DB.prepare('SELECT COUNT(*) AS n FROM courses').first();
   return json({service:'ISPL CMS E14C Staging',database:'connected',courses:r.n,production:false});
  }
  if(p==='/usb-login.js'&&m==='GET')return response(loginJS,200,{'content-type':'text/javascript; charset=utf-8'});
  if(p==='/staging-home.js'&&m==='GET')return response(homeJS,200,{'content-type':'text/javascript; charset=utf-8'});
  if(p==='/login'&&m==='GET')return response(loginHTML,200,{'content-type':'text/html; charset=utf-8'});
  if(p==='/auth/usb/start'&&m==='POST')return await usbStart(request,env);
  if(p==='/auth/usb/prepare'&&m==='POST')return await usbPrepare(request,env);
  if(p==='/auth/usb/finish'&&m==='POST')return await usbFinish(request,env);
  const user=await session(request,env);
  if(p==='/auth/logout'&&m==='POST'){
   if(!user||!originOk(request)||request.headers.get('x-csrf-token')!==user.csrf)return fail('拒絕操作',403);
   await env.DB.prepare('DELETE FROM admin_sessions WHERE actor=?').bind(user.actor).run();
   return response(JSON.stringify({ok:true}),200,{'content-type':'application/json','set-cookie':clearCookie()});
  }
  if(p==='/admin/courses'&&m==='GET')return user?response(coursesHTML,200,{'content-type':'text/html; charset=utf-8'}):Response.redirect(url.origin+'/login',302);
  if(p==='/admin-courses.js'&&m==='GET')return user?response(coursesJS,200,{'content-type':'text/javascript; charset=utf-8'}):authFail();
  if(p==='/admin/materials'&&m==='GET')return user?response(materialsHTML,200,{'content-type':'text/html; charset=utf-8'}):Response.redirect(url.origin+'/login',302);
  if(p==='/admin-materials.js'&&m==='GET')return user?response(materialsJS,200,{'content-type':'text/javascript; charset=utf-8'}):authFail();

  if(p==='/api/admin/publish/sha'&&m==='GET'){
   if(!user)return authFail();
   const enabled=env.CMS_GITHUB_WRITE_ENABLED==='true'&&!!env.CMS_GITHUB_TOKEN;
   if(!enabled)return json({sha:null,branch:'ispl-cms-staging',write_enabled:false,reason:'GitHub Staging 寫入尚未啟用；目前不需要取得 SHA'});
   const endpoint='https://api.github.com/repos/ISPL-Lab/ispl-website/contents/courses/ispl_teaching_materials.json?ref=ispl-cms-staging';
   const r=await fetch(endpoint,{headers:{authorization:'Bearer '+env.CMS_GITHUB_TOKEN,accept:'application/vnd.github+json','user-agent':'ISPL-CMS-Staging','x-github-api-version':'2022-11-28'},redirect:'follow',cache:'no-store'});
   if(!r.ok)return fail('GitHub 已認證 SHA 查詢失敗：HTTP '+r.status,502);
   const d=await r.json();if(d.type!=='file'||typeof d.sha!=='string'||d.sha.length!==40)return fail('GitHub SHA 資料不符',502);
   return json({sha:d.sha,branch:'ispl-cms-staging',write_enabled:true});
  }
  if(p==='/api/admin/publish/commit'&&m==='POST'){
   if(!user)return authFail();
   if(!originOk(request)||request.headers.get('x-csrf-token')!==user.csrf)return fail('CSRF 或 Origin 不符',403);
   if(!(request.headers.get('content-type')||'').toLowerCase().startsWith('application/json'))return fail('僅接受 JSON',415);
   const body=await request.json().catch(()=>null);
   if(!body||body.confirm!=='PUBLISH-ISPL-STAGING'||typeof body.expected_sha!=='string'||!/^[a-f0-9]{40}$/.test(body.expected_sha))return fail('缺少確認字串或 GitHub 檔案 SHA',400);
   if(env.CMS_GITHUB_WRITE_ENABLED!=='true')return fail('Staging GitHub 寫入功能尚未啟用',403);
   if(!env.CMS_GITHUB_TOKEN)return fail('尚未設定 GitHub 專用存取權杖',503);
   const endpoint='https://api.github.com/repos/ISPL-Lab/ispl-website/contents/courses/ispl_teaching_materials.json';
   const headers={authorization:'Bearer '+env.CMS_GITHUB_TOKEN,accept:'application/vnd.github+json','user-agent':'ISPL-CMS-Staging','x-github-api-version':'2022-11-28'};
   const source=await fetch(endpoint+'?ref=ispl-cms-staging',{headers,redirect:'follow',cache:'no-store'});
   if(!source.ok)return fail('GitHub 原始檔讀取失敗：'+source.status,502);
   const file=await source.json();
   if(file.type!=='file'||file.sha!==body.expected_sha||typeof file.content!=='string'||file.encoding!=='base64')return fail('GitHub 檔案版本已變動或格式不符，請重新預覽',409);
   const decoded=atob(file.content.split('\\n').join('').split('\\r').join('').split(' ').join(''));
   const bytes=Uint8Array.from(decoded,c=>c.charCodeAt(0));
   let catalog;try{catalog=JSON.parse(new TextDecoder().decode(bytes));}catch{return fail('GitHub 教材 JSON 無法解析',502);}
   if(!catalog||!Array.isArray(catalog.materials)||catalog.materials.length>10000)return fail('GitHub 教材格式不符',502);
   const query=await env.DB.prepare("SELECT m.id,m.unit,m.title,m.filename,m.version,m.drive_url,c.title AS course_title FROM materials m JOIN courses c ON c.id=m.course_id WHERE m.status='published' ORDER BY m.id LIMIT 501").all();
   const rows=query.results||[];if(rows.length>500)return fail('D1 已發布教材超過單次發布上限',409);
   const norm=x=>typeof x==='string'?x.trim():'';
   const key=x=>JSON.stringify([norm(x.course),norm(x.unit),norm(x.filename)]);
   const lookup=new Map(),seen=new Set();
   for(const x of catalog.materials){if(!x||typeof x!=='object')return fail('GitHub 教材格式不符',502);const k=key(x);if(lookup.has(k))return fail('GitHub 存在重複教材，禁止寫入',409);lookup.set(k,x);}
   const additions=[];
   for(const m of rows){
    const proposed={course:m.course_title,unit:m.unit,title:m.title,filename:m.filename,version:m.version,url:m.drive_url};
    const k=key(proposed);if(seen.has(k))return fail('D1 存在重複教材，禁止寫入',409);seen.add(k);
    const old=lookup.get(k);
    if(old){
     const same=['course','unit','filename','version','url'].every(field=>norm(old[field])===norm(proposed[field]))&&(!old.title||norm(old.title)===norm(proposed.title));
     if(!same)return fail('存在衝突教材，整批發布已取消',409);
    }else{
     if(typeof proposed.url!=='string'||!proposed.url.startsWith('https://drive.google.com/'))return fail('教材連結必須為 Google Drive HTTPS',409);
     additions.push({...proposed,published_at:new Date().toISOString()});
    }
   }
   if(additions.length===0)return json({ok:true,changed:false,added:0,branch:'ispl-cms-staging'});
   const next={...catalog,generated_at:new Date().toISOString(),materials:[...catalog.materials,...additions]};
   const encoded=new TextEncoder().encode(JSON.stringify(next,null,2)+String.fromCharCode(10));
   let binary='';for(let i=0;i<encoded.length;i+=8192)binary+=String.fromCharCode(...encoded.subarray(i,i+8192));
   const payload={message:'cms(staging): publish '+additions.length+' approved materials',content:btoa(binary),sha:file.sha,branch:'ispl-cms-staging'};
   const put=await fetch(endpoint,{method:'PUT',headers:{...headers,'content-type':'application/json'},body:JSON.stringify(payload),redirect:'follow'});
   if(put.status===409||put.status===422)return fail('GitHub 檔案版本衝突，請重新預覽',409);
   if(!put.ok)return fail('GitHub 寫入失敗：HTTP '+put.status,502);
   const result=await put.json();
   await env.DB.prepare('INSERT INTO audit_log(actor,action,detail) VALUES(?,?,?)').bind(user.actor,'materials.github_publish',JSON.stringify({branch:'ispl-cms-staging',added:additions.length,commit:result.commit?.sha||''})).run().catch(e=>console.error('Publish audit failure',String(e)));
   return json({ok:true,changed:true,added:additions.length,branch:'ispl-cms-staging',commit:result.commit?.sha||null});
  }
  if(p==='/api/admin/publish/preflight'&&m==='POST'){
   if(!user)return authFail();
   if(!originOk(request)||request.headers.get('x-csrf-token')!==user.csrf)return fail('拒絕操作：CSRF 或 Origin 不符',403);
   if(!(request.headers.get('content-type')||'').toLowerCase().startsWith('application/json'))return fail('僅接受 JSON',415);
   const input=await request.json().catch(()=>null);
   if(!input||input.confirm!=='ISPL-STAGING-PREFLIGHT')return fail('缺少明確的 Staging 預檢確認',400);
   const source='https://raw.githubusercontent.com/ISPL-Lab/ispl-website/ispl-cms-staging/courses/ispl_teaching_materials.json';
   const gh=await fetch(source,{headers:{accept:'application/json'},redirect:'follow',cf:{cacheTtl:0}});
   if(!gh.ok)return fail('GitHub Staging 清單讀取失敗：'+gh.status,502);
   const raw=await gh.text();if(raw.length>2000000)return fail('GitHub 清單過大',502);
   let catalog;try{catalog=JSON.parse(raw);}catch{return fail('GitHub JSON 格式錯誤',502);}
   if(!catalog||!Array.isArray(catalog.materials)||catalog.materials.length>10000)return fail('GitHub 清單結構不符',502);
   const q=await env.DB.prepare("SELECT m.id,m.unit,m.title,m.filename,m.version,m.drive_url,c.title AS course_title FROM materials m JOIN courses c ON c.id=m.course_id WHERE m.status='published' ORDER BY m.id LIMIT 501").all();
   const records=q.results||[];if(records.length>500)return fail('已發布教材超出單次預檢上限，禁止發布',409);
   const norm=x=>typeof x==='string'?x.trim():'';
   const key=x=>JSON.stringify([norm(x.course),norm(x.unit),norm(x.filename)]);
   const existing=new Map(),seen=new Set();let duplicate=0;
   for(const x of catalog.materials){if(!x||typeof x!=='object')return fail('GitHub 教材資料無效',502);const k=key(x);if(existing.has(k))duplicate++;existing.set(k,x);}
   let add=0,keep=0,conflict=0;
   for(const m of records){
    const p={course:m.course_title,unit:m.unit,title:m.title,filename:m.filename,version:m.version,url:m.drive_url};
    const k=key(p);if(seen.has(k)){conflict++;continue;}seen.add(k);
    const old=existing.get(k);
    if(!old){add++;continue;}
    const same=['course','unit','filename','version','url'].every(field=>norm(old[field])===norm(p[field]))&&(!old.title||norm(old.title)===norm(p.title));
    if(same)keep++;else conflict++;
   }
   const blocked=duplicate>0||conflict>0;
   return json({preflight:true,write_enabled:false,branch:'ispl-cms-staging',production:false,github_existing:catalog.materials.length,d1_published:records.length,add,keep,conflict,duplicate_existing:duplicate,blocked,reason:blocked?'偵測到重複或衝突教材，禁止寫入':'預檢通過；實際 GitHub 寫入功能尚未啟用',preserve_existing:true});
  }
  if(p==='/api/admin/publish/preview'&&m==='GET'){
   if(!user)return authFail();
   const source='https://raw.githubusercontent.com/ISPL-Lab/ispl-website/ispl-cms-staging/courses/ispl_teaching_materials.json';
   const gh=await fetch(source,{headers:{accept:'application/json'},redirect:'follow',cf:{cacheTtl:0}});
   if(!gh.ok)return fail('GitHub 教材清單讀取失敗：'+gh.status,502);
   const raw=await gh.text();
   if(raw.length>2000000)return fail('GitHub 教材清單過大',502);
   let catalog;try{catalog=JSON.parse(raw);}catch{return fail('GitHub JSON 無法解析',502);}
   if(!catalog||!Array.isArray(catalog.materials)||catalog.materials.length>10000)return fail('GitHub 教材格式不符',502);
   const existing=catalog.materials;
   const q=await env.DB.prepare("SELECT m.id,m.unit,m.title,m.filename,m.version,m.drive_url,c.title AS course_title FROM materials m JOIN courses c ON c.id=m.course_id WHERE m.status='published' ORDER BY m.id LIMIT 500").all();
   const records=q.results||[],norm=x=>typeof x==='string'?x.trim():'';
   const key=x=>JSON.stringify([norm(x.course),norm(x.unit),norm(x.filename)]);
   const lookup=new Map(),matched=new Set(),results=[];
   for(const x of existing){if(!x||typeof x!=='object')return fail('GitHub 教材項目無效',502);const k=key(x);lookup.set(k,[...(lookup.get(k)||[]),x]);}
   for(const m of records){
    const proposed={course:m.course_title,unit:m.unit,title:m.title,filename:m.filename,version:m.version,url:m.drive_url};
    const k=key(proposed),matches=lookup.get(k)||[];matched.add(k);
    let action='add',reason='GitHub 尚無相同課程、單元及檔名';
    if(matches.length>1){action='conflict';reason='GitHub 存在重複教材';}
    else if(matches.length===1){
     const old=matches[0];
     const same=['course','unit','filename','version','url'].every(field=>norm(old[field])===norm(proposed[field]))&&(!old.title||norm(old.title)===norm(proposed.title));
     action=same?'keep':'conflict';reason=same?'無須變更':'版本、連結或標題不同，需人工確認';
    }
    results.push({id:m.id,action,reason,proposed});
   }
   return json({read_only:true,source,branch:'ispl-cms-staging',github_existing:existing.length,d1_published:records.length,preserved_existing:existing.filter(x=>!matched.has(key(x))).length,results,summary:{add:results.filter(x=>x.action==='add').length,keep:results.filter(x=>x.action==='keep').length,conflict:results.filter(x=>x.action==='conflict').length}});
  }
  if(p==='/api/admin/materials'&&m==='GET'){
   if(!user)return authFail();
   const courseId=url.searchParams.get('course_id');
   const query=courseId?'SELECT m.*,c.title AS course_title FROM materials m JOIN courses c ON c.id=m.course_id WHERE m.course_id=? ORDER BY m.updated_at DESC,m.id DESC LIMIT 500':'SELECT m.*,c.title AS course_title FROM materials m JOIN courses c ON c.id=m.course_id ORDER BY m.updated_at DESC,m.id DESC LIMIT 500';
   const rows=courseId?await env.DB.prepare(query).bind(courseId).all():await env.DB.prepare(query).all();
   return json({materials:rows.results||[],limit:500});
  }
  if((p==='/api/admin/materials'&&m==='POST'||/^\/api\/admin\/materials\/[a-f0-9-]{36}$/.test(p)&&m==='PATCH')){
   if(!user)return authFail();
   if(!originOk(request)||request.headers.get('x-csrf-token')!==user.csrf)return fail('CSRF 或 Origin 不符',403);
   if(!/^application\/json(?:\s*;|$)/i.test(request.headers.get('content-type')||''))return fail('僅接受 JSON',415);
   const d=await request.json().catch(()=>null);
   if(!d||typeof d!=='object'||Array.isArray(d))return fail('資料格式錯誤',400);
   const updating=m==='PATCH',id=updating?p.split('/').pop():crypto.randomUUID();
   const existing=updating?await env.DB.prepare('SELECT * FROM materials WHERE id=?').bind(id).first():null;
   if(updating&&!existing)return fail('教材不存在',404);
   const pick=(key,defaultValue)=>Object.hasOwn(d,key)?d[key]:defaultValue;
   const course_id=pick('course_id',existing?.course_id),unit=pick('unit',existing?.unit),title=pick('title',existing?.title),filename=pick('filename',existing?.filename),version=pick('version',existing?.version??'v1'),drive_url=pick('drive_url',existing?.drive_url),status=pick('status',existing?.status??'draft');
   const fields={course_id,unit,title,filename,version,drive_url,status};
   for(const [k,v] of Object.entries(fields)){if(typeof v!=='string'||!v.trim())return fail('欄位不得空白：'+k,400);fields[k]=v.trim();}
   if(fields.course_id.length>100||fields.unit.length>100||fields.title.length>160||fields.filename.length>255||fields.version.length>40||fields.drive_url.length>2048||!['draft','review','published'].includes(fields.status))return fail('教材欄位不符合規範',400);
   let drive;try{drive=new URL(fields.drive_url);}catch{return fail('Google Drive 連結無效',400);}
   if(drive.protocol!=='https:'||drive.hostname!=='drive.google.com'||drive.username||drive.password)return fail('僅接受 Google Drive HTTPS 連結',400);
   const course=await env.DB.prepare('SELECT id FROM courses WHERE id=?').bind(fields.course_id).first();
   if(!course)return fail('課程不存在',400);
   if(updating){
    await env.DB.prepare('UPDATE materials SET course_id=?,unit=?,title=?,filename=?,version=?,drive_url=?,status=?,updated_at=CURRENT_TIMESTAMP WHERE id=?').bind(fields.course_id,fields.unit,fields.title,fields.filename,fields.version,fields.drive_url,fields.status,id).run();
   }else{
    await env.DB.prepare('INSERT INTO materials(id,course_id,unit,title,filename,version,drive_url,status) VALUES(?,?,?,?,?,?,?,?)').bind(id,fields.course_id,fields.unit,fields.title,fields.filename,fields.version,fields.drive_url,fields.status).run();
   }
   await env.DB.prepare('INSERT INTO audit_log(actor,action,detail) VALUES(?,?,?)').bind(user.actor,updating?'material.update':'material.create',id).run().catch(e=>console.error('Material audit failure',String(e)));
   return json({ok:true,material:{id,...fields}},updating?200:201);
  }
  if(p==='/api/admin/courses/schema'&&m==='GET'){
   if(!user)return authFail();
   const info=await env.DB.prepare('PRAGMA table_info(courses)').all();
   const columns=(info.results||[]).map(x=>({name:x.name,type:x.type,notnull:Boolean(x.notnull),primary_key:Boolean(x.pk),default_value:x.dflt_value??null}));
   if(!columns.length)return fail('找不到 courses 資料表',503);
   const count=await env.DB.prepare('SELECT COUNT(*) AS n FROM courses').first();
   return json({table:'courses',columns,row_count:count?.n??0,read_only:true,delete_enabled:false});
  }
  if(p==='/api/admin/courses'&&m==='POST'){
   if(!user)return authFail();
   if(!originOk(request)||request.headers.get('x-csrf-token')!==user.csrf)return fail('拒絕操作：CSRF 或 Origin 不符',403);
   if(!/^application\/json(?:\s*;|$)/i.test(request.headers.get('content-type')||''))return fail('僅接受 JSON',415);
   const d=await request.json().catch(()=>null);
   if(!d||typeof d!=='object'||Array.isArray(d))return fail('資料格式錯誤',400);
   const title=typeof d.title==='string'?d.title.trim():'';
   const slug=typeof d.slug==='string'?d.slug.trim():'';
   const description=typeof d.description==='string'?d.description.trim():'';
   if(!title||title.length>120||!/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(slug)||slug.length>80||description.length>2000)return fail('課程欄位不符合規範',400);
   const existing=await env.DB.prepare('SELECT id FROM courses WHERE slug=? LIMIT 1').bind(slug).first();
   if(existing)return fail('課程識別碼已存在，請使用其他 slug',409);
   const id=crypto.randomUUID();
   const result=await env.DB.prepare('INSERT INTO courses(id,title,slug,description,active) SELECT ?,?,?,?,1 WHERE NOT EXISTS (SELECT 1 FROM courses WHERE slug=?)').bind(id,title,slug,description,slug).run();
   if(result.meta?.changes!==1)return fail('課程識別碼已存在或新增未完成',409);
   await env.DB.prepare('INSERT INTO audit_log(actor,action,detail) VALUES(?,?,?)').bind(user.actor,'course.create',id).run().catch(e=>console.error('Course audit failure',String(e)));
   return json({ok:true,course:{id,title,slug,description,active:1}},201);
  }
  if(p==='/api/admin/courses'&&m==='GET'){
   if(!user)return authFail();
   const info=await env.DB.prepare('PRAGMA table_info(courses)').all();
   const columns=(info.results||[]).map(x=>x.name).filter(x=>typeof x==='string');
   if(!columns.length)return fail('找不到課程資料表欄位',503);
   const rows=await env.DB.prepare('SELECT * FROM courses LIMIT 500').all();
   return json({courses:rows.results||[],columns,read_only:true,limit:500});
  }
  if(p==='/admin'&&m==='GET')return user?response(adminHTML,200,{'content-type':'text/html; charset=utf-8'}):Response.redirect(url.origin+'/login',302);
  if(p==='/admin.js'&&m==='GET')return user?response(adminJS,200,{'content-type':'text/javascript; charset=utf-8'}):authFail();
  if(p==='/admin.css'&&m==='GET')return user?response(adminCSS,200,{'content-type':'text/css; charset=utf-8'}):authFail();
  if(p==='/api/session'&&m==='GET')return user?json({actor:user.actor,csrf:user.csrf,production:false}):authFail();
  if(p==='/'&&m==='GET')return user?response(homeHTML,200,{'content-type':'text/html; charset=utf-8'}):Response.redirect(url.origin+'/login',302);
  return fail('找不到路徑',404);
 }catch(e){console.error('ISPL E14C error',String(e));return fail('伺服器處理失敗',500);}
}};