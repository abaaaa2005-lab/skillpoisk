// Проверяет репозитории из repos.json: читает только изменившиеся с прошлого раза.
// Код репозиториев не запускается, файлы только читаются как текст.
import fs from 'node:fs';
import {Readable} from 'node:stream';
import {createGunzip} from 'node:zlib';
import {GUARD} from './rules.mjs';
const TOKEN=process.env.GITHUB_TOKEN||'',MAX=+process.env.MAX||400,SECS=+process.env.SECS||1500,T0=Date.now(),VER=2;
const read=(f,d)=>{try{return JSON.parse(fs.readFileSync(f,'utf8'))}catch{return d}};
const repos=read('repos.json',[]),state=read('state.json',{v:VER,r:{}});let bad=read('bad.json',[]);
if(state.v!==VER){state.v=VER;for(const x of Object.values(state.r))x.h=''}
const get=async(u,o={},n=2)=>{for(let i=0;;i++){try{const r=await fetch(u,{...o,signal:AbortSignal.timeout(20000)});if((r.status===429||r.status>=500)&&i<n){await new Promise(s=>setTimeout(s,1500*(i+1)));continue}return r}catch(e){if(i>=n)throw e}}};
async function pool(list,n,fn){let i=0;await Promise.all(Array.from({length:n},async()=>{while(i<list.length){const x=list[i++];await fn(x)}}))}
const left=()=>SECS*1000-(Date.now()-T0);

// 1. Список заражённых репозиториев от JFrog
try{
  const r=await get('https://research.jfrog.com/leaderboardcoup-skills-sh-campaign-github-kit-skills.csv');
  if(r.ok){const l=(await r.text()).split(/\r?\n/).slice(1).map(x=>x.split(',')[0].trim().toLowerCase()).filter(x=>/^[\w-]+\/[\w.-]+$/.test(x));if(l.length)bad=[...new Set([...bad,...l])].sort()}
}catch(e){console.log('JFrog list: '+e.message)}
fs.writeFileSync('bad.json',JSON.stringify(bad));const BAD=new Set(bad);

// 2. Последний коммит каждого репозитория
let head={};
if(process.env.HEADS&&fs.existsSync(process.env.HEADS))head=read(process.env.HEADS,{});else 
if(TOKEN){
  for(let i=0;i<repos.length;i+=80){
    const part=repos.slice(i,i+80),q='{'+part.map((n,j)=>{const [o,r]=n.split('/');return `r${j}:repository(owner:${JSON.stringify(o)},name:${JSON.stringify(r)}){defaultBranchRef{target{oid}}}`}).join(' ')+'}';
    const r=await get('https://api.github.com/graphql',{method:'POST',headers:{Authorization:'Bearer '+TOKEN,'Content-Type':'application/json','User-Agent':'guard'},body:JSON.stringify({query:q})});
    const j=await r.json();if(!j.data){console.log('graphql',r.status);continue}
    const gone=new Set((j.errors||[]).filter(e=>e.type==='NOT_FOUND').map(e=>e.path&&e.path[0]));
    part.forEach((n,k)=>{const x=j.data['r'+k];head[n]=x?.defaultBranchRef?.target?.oid||(gone.has('r'+k)?'gone':null)});
  }
}else await pool(repos,16,async n=>{
  try{const r=await get('https://github.com/'+n+'.git/info/refs?service=git-upload-pack',{headers:{'User-Agent':'git/2.45'}});
    if(r.status===401||r.status===404){head[n]='gone';r.body?.cancel();return}
    const rd=r.body.getReader();let s='';while(s.length<400){const {done,value}=await rd.read();if(done)break;s+=Buffer.from(value).toString('latin1')}rd.cancel();
    head[n]=/([0-9a-f]{40}) HEAD/.exec(s)?.[1]||null;
  }catch{head[n]=null}
});

if(process.env.HEADS)fs.writeFileSync(process.env.HEADS,JSON.stringify(head));
// 3. Чтение изменившихся
const todo=repos.filter(n=>head[n]&&head[n]!=='gone'&&(state.r[n]?.h!==head[n])).sort((a,b)=>(state.r[a]?.t||0)-(state.r[b]?.t||0)).slice(0,MAX);
console.log('heads',Object.values(head).filter(Boolean).length,'to read',todo.length);
let done=0,fail=0;
// Архив репозитория читается потоком: на диск ничего не пишется и ничего не запускается
const WANT=/(^|\/)SKILL\.md$|(^|\/)commands\/[^/]*\.md$|\.json$|\.(sh|bash|zsh|py|js|mjs|cjs|ts|ps1|psm1|bat|cmd|vbs|rb|pl)$/i;
async function archive(n,sha){
  const r=await fetch('https://codeload.github.com/'+n+'/tar.gz/'+sha,{signal:AbortSignal.timeout(+process.env.WAIT||90000)});
  if(!r.ok)throw new Error('archive '+r.status);
  const files=[],body=new Map();let keep=0,seen=0,long='',part=false;
  const src=Readable.fromWeb(r.body),gz=createGunzip();src.on('error',e=>gz.destroy(e));gz.on('close',()=>src.destroy());src.pipe(gz);
  let buf=Buffer.alloc(0),need=512,mode='h',cur=null;
  for await(const ch of gz){
    seen+=ch.length;if(seen>4e8){part=true;gz.destroy();break}
    buf=buf.length?Buffer.concat([buf,ch]):ch;
    for(;;){
      if(mode==='skip'){const k=Math.min(need,buf.length);buf=buf.subarray(k);need-=k;if(need)break;mode='h';need=512;continue}
      if(buf.length<need)break;
      const b=buf.subarray(0,need);buf=buf.subarray(need);
      if(mode==='h'){
        if(!b[0]){need=512;continue}
        const str=(o,l)=>{const x=b.subarray(o,o+l),z=x.indexOf(0);return x.subarray(0,z<0?l:z).toString('utf8')};
        const size=parseInt(str(124,12).trim()||'0',8)||0,type=String.fromCharCode(b[156]||48),pre=str(345,155);
        let name=long||(pre?pre+'/':'')+str(0,100);const pad=Math.ceil(size/512)*512;
        if(type==='x'||type==='L'){cur={type,size};mode='d';need=pad;if(!pad)mode='h',need=512;continue}
        if(type==='g'){mode='skip';need=pad;if(!pad)mode='h',need=512;continue}
        long='';name=name.slice(name.indexOf('/')+1);
        if(type==='0'&&name){files.push({name,size});
          if(size&&size<=4e5&&keep<8e7&&WANT.test(name)){cur={type,size,name};mode='d';need=pad;continue}}
        mode=pad?'skip':'h';need=pad||512;continue;
      }
      const d=b.subarray(0,cur.size);
      if(cur.type==='x'){const m=/\d+ path=([^\n]*)\n/.exec(d.toString('utf8'));if(m)long=m[1]}
      else if(cur.type==='L')long=d.toString('utf8').replace(/\0+$/,'');
      else{body.set(cur.name,Buffer.from(d));keep+=cur.size}
      mode='h';need=512;
    }
  }
  return {files,body,part};
}
await pool(todo,+process.env.PAR||8,async n=>{
  if(left()<0)return;const sha=head[n];
  try{
    const {files,body,part}=await archive(n,sha);
    const {list,all}=GUARD.pick(files,'',400),found=GUARD.tree(files);let ok=0;
    for(const p of list){const b=body.get(p);if(b){ok++;found.push(...GUARD.text(p,b.toString('utf8')))}}
    const s=GUARD.sum(found);state.r[n]={h:sha,l:s.lv,f:s.f,n:ok,m:all,t:Date.now(),...(part?{part:1}:{})};done++;
  }catch(e){fail++;state.r[n]={...state.r[n],t:Date.now()};if(process.env.LOG)console.log(n,e.message)}
});
// 4. Итог для сайта
const out={v:VER,date:new Date().toISOString(),total:repos.length,done:0,bad,r:{},c:{}};
for(const n of repos){
  const x=state.r[n]||{};
  if(BAD.has(n.toLowerCase())){out.r[n]=[3,[['list',3,'',0]]];continue}
  if(head[n]==='gone'){out.r[n]=[1,[['gone',1,'',0]]];continue}
  if(!x.h)continue;out.done++;out.c[n]=x.h.slice(0,10);if(x.l)out.r[n]=[x.l,x.f];
}
for(const n of Object.keys(state.r))if(!repos.includes(n))delete state.r[n];
fs.writeFileSync('state.json',JSON.stringify(state));fs.writeFileSync('status.json',JSON.stringify(out));
const c=[0,0,0,0];Object.values(out.r).forEach(x=>c[x[0]]++);
console.log('read',done,'failed',fail,'checked total',out.done+'/'+out.total,'levels 1/2/3:',c[1],c[2],c[3],'sec',Math.round((Date.now()-T0)/1000));