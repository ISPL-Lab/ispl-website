/* ISPL CMS Hotfix06: native course-card rendering, safe text-only DOM. */
(()=>{'use strict';
const mount=document.getElementById('ispl-cms-course-materials');if(!mount)return;
const course=mount.dataset.course||'',network=mount.dataset.layout==='network';
const node=(tag,value,cls)=>{const el=document.createElement(tag);if(value)el.textContent=value;if(cls)el.className=cls;return el};
const empty=(message)=>{const p=node('p',message);p.style.gridColumn='1 / -1';mount.replaceChildren(p)};
fetch('./ispl_teaching_materials.json',{cache:'no-store'}).then(r=>{if(!r.ok)throw Error('HTTP '+r.status);return r.json()}).then(data=>{
if(!Array.isArray(data.materials))throw Error('Invalid catalog');
const items=data.materials.filter(m=>m&&m.course===course&&typeof m.url==='string'&&/^https:\/\/drive\.google\.com\//.test(m.url));
const list=mount.parentElement;if(!list)return;
// The mount is a temporary placeholder; actual cards must be DIRECT children of
// the original grid, otherwise its CSS grid card layout will break.
if(!items.length){empty('目前尚無正式發布教材。');return;}
const cards=[];
for(const [i,m] of items.entries()){
const label=String(m.unit||'教材');const title=String(m.filename||label);
const card=node('article','',network?'course-card':'material-card');
const number=node('div',network?label:'CH'+String(i+1),network?'course-number':'material-number');
const info=node('div','',network?'':'material-info');
info.append(node('div',network?'CMS MATERIAL':'COURSE MATERIAL',network?'course-type':'material-type'));
info.append(node(network?'h2':'h3',label));
const desc=node('p',title+' · '+String(m.version||''));info.append(desc);
const link=node('a',network?'開啟教材':'開啟教材',network?'course-link':'download-btn');
link.href=m.url;link.target='_blank';link.rel='noopener noreferrer';
if(network){card.append(number,info,link);}else{
const meta=node('div','', 'material-meta');meta.append(node('span',String(m.version||'')),node('span',title));info.append(meta);
const actions=node('div','','download-area');actions.append(link);card.append(number,info,actions);
}
cards.push(card);
}
list.replaceChildren(...cards);
}).catch(()=>empty('教材清單讀取失敗，請稍後再試。'));
})();
