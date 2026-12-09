/* ISPL CMS Hotfix07 — native card metadata and safe rendering. */
(()=>{'use strict';
const mount=document.getElementById('ispl-cms-course-materials');if(!mount)return;
const course=mount.dataset.course||'';
const network=mount.dataset.layout==='network';
const node=(tag,value,cls)=>{const e=document.createElement(tag);if(value!==undefined&&value!==null)e.textContent=String(value);if(cls)e.className=cls;return e;};
const message=(text)=>{const p=node('p',text);p.style.gridColumn='1 / -1';mount.replaceChildren(p);};
const safeText=(v,fallback='')=>typeof v==='string'&&v.trim()?v.trim():fallback;
const chapter=(unit)=>{const m=unit.match(/(?:^|\b)(?:CH|Chapter|第)?\s*0*(\d{1,3})(?:\s*章)?/i);return m?'CH'+m[1]:unit;};
const validLink=(url)=>{try{const u=new URL(url);return u.protocol==='https:'&&u.hostname==='drive.google.com';}catch{return false;}};
fetch('./ispl_teaching_materials.json',{cache:'no-store'}).then(r=>{if(!r.ok)throw Error('HTTP '+r.status);return r.json();}).then(data=>{
if(!data||!Array.isArray(data.materials))throw Error('Invalid catalog');
const items=data.materials.filter(m=>m&&m.course===course&&validLink(m.url));
if(!items.length){message('目前尚無正式發布教材。');return;}
const cards=[];
for(const [i,m] of items.entries()){
const unit=safeText(m.unit,'教材 '+(i+1));
const title=safeText(m.title,unit);
const filename=safeText(m.filename,'教材檔案');
const version=safeText(m.version);
const description=safeText(m.description,filename);
const type=safeText(m.material_type,network?'COURSE MATERIAL':'LECTURE SLIDES');
const card=node('article','',network?'course-card':'material-card');
const number=node('div',network?chapter(unit):chapter(unit),network?'course-number':'material-number');
const info=node('div','',network?'':'material-info');
info.append(node('div',type,network?'course-type':'material-type'));
info.append(node(network?'h2':'h3',title));
if(description&&description!==title)info.append(node('p',description));
const meta=node('div','',network?'course-tags':'material-meta');
meta.append(node('span',unit));if(version)meta.append(node('span',version));
const ext=filename.includes('.')?filename.split('.').pop().toUpperCase():'';if(ext)meta.append(node('span',ext));
info.append(meta);
const link=node('a','開啟教材',network?'course-link':'download-btn');
link.href=m.url;link.target='_blank';link.rel='noopener noreferrer';
if(network){card.append(number,info,link);}else{const area=node('div','','download-area');area.append(link);card.append(number,info,area);}
cards.push(card);
}
// Keep the existing mount and its original parent; never insert below the footer.
mount.replaceWith(...cards);
}).catch(()=>message('教材清單讀取失敗，請稍後再試。'));
})();
