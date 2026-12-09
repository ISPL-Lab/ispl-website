/* ISPL CMS course materials integration: no credentials, public index only. */
(()=>{'use strict';const mount=document.getElementById('ispl-cms-course-materials');if(!mount)return;
const course=mount.dataset.course||'';const heading=document.createElement('h2');heading.textContent='CMS 正式發布教材';mount.append(heading);
const info=document.createElement('p');info.textContent='正在載入教材…';mount.append(info);
fetch('./ispl_teaching_materials.json',{cache:'no-store'}).then(r=>{if(!r.ok)throw Error('HTTP '+r.status);return r.json()}).then(data=>{
 if(!Array.isArray(data.materials))throw Error('Invalid catalog');const items=data.materials.filter(m=>m&&m.course===course&&typeof m.url==='string'&&/^https:\/\/drive\.google\.com\//.test(m.url));
 info.remove();if(!items.length){const p=document.createElement('p');p.textContent='目前尚無 CMS 正式發布教材。';mount.append(p);return}
 for(const m of items){const row=document.createElement('div');row.style.cssText='padding:14px 0;border-top:1px solid #dce7f3;display:flex;justify-content:space-between;gap:16px;flex-wrap:wrap';
 const label=document.createElement('div');const title=document.createElement('strong');title.textContent=String(m.unit||'教材')+' · '+String(m.version||'');const detail=document.createElement('div');detail.textContent=String(m.filename||'')+' · '+(Number(m.size_bytes||0)/1048576).toFixed(1)+' MB';detail.style.cssText='color:#607087;font-size:13px';label.append(title,detail);
 const a=document.createElement('a');a.href=m.url;a.textContent='下載教材';a.target='_blank';a.rel='noopener noreferrer';a.style.cssText='background:#0A2D5C;color:#fff;text-decoration:none;padding:10px 16px;border-radius:8px';row.append(label,a);mount.append(row)}
}).catch(()=>{info.textContent='目前無法讀取 CMS 教材目錄，請稍後再試。'});
})();
