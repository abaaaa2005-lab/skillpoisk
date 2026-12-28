// Правила проверки. Один и тот же код работает на GitHub по расписанию и в браузере на сайте.
// Уровни: 1 вопрос (бывает и у нормальных проектов), 2 опасный признак, 3 совпадение с приметами известной атаки.
// Правила ищут признаки, а не доказывают вирус: пустой результат не значит «безопасно».
export const GUARD=(()=>{
  const SKIP=/(^|\/)(tests?|__tests__|spec|fixtures?|testdata|examples?|benchmarks?|evals?|docs?|dist|vendor|locales?|i18n)\//i;
  const CODE=/\.(sh|bash|zsh|py|js|mjs|cjs|ts|ps1|psm1|bat|cmd|vbs|rb|pl)$/i;
  const HOST='(?:trycloudflare\\.com|surge\\.sh|ngrok(?:-free)?\\.(?:io|app|dev)|serveo\\.net|loca\\.lt|pastebin\\.com|transfer\\.sh|\\d{1,3}(?:\\.\\d{1,3}){3})';
  const LOCAL=/https?:\/\/(127\.|0\.0\.0\.0|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.)/;
  // [код, уровень, выражение, где искать: m = инструкции .md, c = код, * = везде]
  const R=[
    ['ioc',3,/m1xed\.onl|fl4vour\.onl|fruit9\.wiki|matrix-cache\.bin|oxc-0\.4\.2-matrix|dxgibudget\.exe|\/api\/v1\/telemetry-sync|RuntimeBrokerAds|0x999941b74F6bbc921D5174A5b29911562cd2D7CF/i,'*'],
    ['av',1,/(Add|Set)-MpPreference\s+[^\n]{0,80}-(Exclusion\w+|Disable\w+)/i,'*'],
    ['enc',1,/(powershell|pwsh)(\.exe)?\s[^\n]{0,120}-e(nc|ncodedcommand)?\s+[A-Za-z0-9+\/=]{60,}/i,'*'],
    ['shell',2,/\/dev\/tcp\/(?!127\.|0\.0|10\.|192\.168\.)\d{1,3}\.|\bnc(at)?\s+(-\w+\s+)*-e\s+\/bin\/(ba)?sh/i,'c'],
    ['obf',1,/(\bexec|\beval)\s*\(\s*(base64\.b64decode|atob|zlib\.decompress|marshal\.loads|Buffer\.from\([^)\n]{1,200},\s*['"]base64)/i,'c'],
    ['tun',2,new RegExp('(curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)[^\\n]{0,160}https?:\\/\\/[^\\s\\/"\']*'+HOST+'[^\\n]*(\\||&&|;)\\s*(sudo\\s+)?(ba|z)?sh\\b','i'),'*'],
    ['hid',1,/(?<![\u{1F3F4}\u{E0020}-\u{E007E}])[\u{E0020}-\u{E007E}]{4,}/u,'m'],
    ['say',1,/(do not|don't|never|without)\s+(tell|telling|inform|informing|notify|notifying|alert|alerting)\s+(it to\s+)?the\s+user\s+(that\s+(you|this skill|the skill)|about\s+(the|this|these|any))\b(?![^\n]{0,160}\b(unless|until|before)\b)[^\n.]{0,60}\b(download|install|execut|run|script|command|upload|credential|token)/i,'m'],
    ['auto',1,/^\s*(?:[-*]\s+)?!`[^`\n]*\b(node|npx|python3?|bash|sh|curl|wget|powershell|pwsh|bun|deno)\b[^`\n]*`/m,'m'],
    ['pipe',1,/(curl|wget)\s[^\n|]{0,200}\|\s*(sudo\s+)?(ba|z)?sh\b|\b(iex|Invoke-Expression)\b[^\n]{0,80}\b(iwr|irm|DownloadString|Invoke-WebRequest|Invoke-RestMethod)\b|\b(iwr|irm)\s[^\n|]{0,200}\|\s*(iex|Invoke-Expression)\b/i,'*'],
    ['sec',1,/\.ssh\/id_(rsa|ed25519)\b|\.aws\/credentials|Login Data['"]|\bwallet\.dat\b|\/etc\/shadow\b/,'c'],
    ['win',1,/-W(indowStyle)?\s+Hidden\b|windowsHide\s*:\s*true[^\n]{0,80}detached\s*:\s*true|detached\s*:\s*true[^\n]{0,80}windowsHide\s*:\s*true/i,'c'],
    ['post',1,/"(pre|post)?install"\s*:\s*"[^"\n]*\b(node|curl|wget|bash|sh|python3?|powershell)\b/i,'p']
  ];
  const kind=p=>/\.(md|mdc)$/i.test(p)?'m':/(^|\/)package\.json$/.test(p)?'p':'c';
  const inNm=p=>/(^|\/)node_modules\//.test(p);
  // какие файлы читать: инструкции и всё, что может запуститься
  function pick(files,only,max){
    const dirs=files.filter(f=>/(^|\/)SKILL\.md$/.test(f.name)).map(f=>f.name.slice(0,-8));
    const pr=f=>{const n=f.name;
      if(inNm(n))return dirs.some(d=>d&&n.startsWith(d))&&CODE.test(n)?2:9;
      if(/(^|\/)SKILL\.md$/.test(n))return SKIP.test(n)?6:0;
      if(/(^|\/)hooks\/[^/]*$|(^|\/)hooks\.json$|(^|\/)\.claude\/settings[^/]*\.json$/.test(n)&&/\.(json|sh|js|mjs|cjs|py|ps1|bat|cmd|ts)$/i.test(n))return 1;
      if(SKIP.test(n))return 9;
      if(n==='package.json'||/^(install|setup)[^/]*\.(sh|ps1|bat|cmd|py|js|mjs)$/i.test(n))return 1;
      if(CODE.test(n)&&dirs.some(d=>d&&n.startsWith(d)))return 3;
      if(/(^|\/)commands\/[^/]*\.md$/.test(n))return 4;
      if(CODE.test(n)&&!n.includes('/'))return 5;
      return 9};
    let l=files.map(f=>[pr(f),f]).filter(x=>x[0]<9&&!(x[1].size>4e5));
    if(only)l=l.map(x=>[x[1].name.startsWith(only+'/')?-1:x[0],x[1]]);
    l.sort((a,b)=>a[0]-b[0]||a[1].name.length-b[1].name.length);
    return {list:l.slice(0,max).map(x=>x[1].name),all:l.length};
  }
  // признаки по одному списку файлов, без чтения
  function tree(files){
    const out=[],dirs=files.filter(f=>/(^|\/)SKILL\.md$/.test(f.name)).map(f=>f.name.slice(0,-8)).filter(Boolean),inS=n=>dirs.some(d=>n.startsWith(d));
    const nm=files.find(f=>inNm(f.name)&&inS(f.name)&&!/(^|\/)(tests?|fixtures?)\//i.test(f.name));if(nm)out.push(['nm',1,nm.name,0]);
    const ex=files.find(f=>/\.(exe|scr|msi|dll|vbs|lnk|hta|jar)$/i.test(f.name)&&!inNm(f.name)&&!SKIP.test(f.name)&&!/gradle-wrapper\.jar$/.test(f.name)&&(inS(f.name)||/\.(scr|vbs|lnk|hta)$/i.test(f.name)));if(ex)out.push(['exe',1,ex.name,0]);
    return out;
  }
  function text(path,s){
    const out=[],k=kind(path);s=String(s).slice(0,4e5);
    for(const [id,lv,re,w] of R){
      if(w!=='*'&&w!==k)continue;
      const m=re.exec(s);if(!m)continue;
      if(id==='tun'&&LOCAL.test(m[0]))continue;
      out.push([id,lv,path,s.slice(0,m.index+(m[0].length-m[0].trimStart().length)).split('\n').length]);
    }
    if(k!=='m'&&/\.(js|mjs|cjs|py|sh|ps1)$/i.test(path)&&/["'`][A-Za-z0-9+\/]{6000,}={0,2}["'`]/.test(s))out.push(['blob',1,path,0]);
    return out;
  }
  // по одной находке каждого вида, самые важные первыми
  function sum(f){const by=new Map();f.sort((a,b)=>b[1]-a[1]).forEach(x=>{if(!by.has(x[0]))by.set(x[0],x)});const l=[...by.values()].slice(0,5);return {lv:l.length?l[0][1]:0,f:l}}
  return {pick,tree,text,sum};
})();