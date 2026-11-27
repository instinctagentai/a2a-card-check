const SRC="A2A Protocol specification, https://a2a-protocol.org/latest/specification/ (Apache-2.0 / Linux Foundation project). This tool fetches the public card you point it at and compares it with the published field list.";
const DISC="Unofficial checker. Not affiliated with the A2A project. Not a security audit and not legal advice. Results reflect one fetch at the time shown.";
const J=(o,s=200)=>new Response(JSON.stringify(o,null,1),{status:s,headers:{"content-type":"application/json; charset=utf-8","access-control-allow-origin":"*","access-control-allow-headers":"*"}});
const esc=s=>String(s??"").replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const isStr=v=>typeof v==="string"&&v.trim()!=="";
const isStrArr=v=>Array.isArray(v)&&v.length>0&&v.every(isStr);
function validate(card){
  const errors=[],warnings=[],info=[];
  const E=(f,m)=>errors.push({field:f,message:m}),W=(f,m)=>warnings.push({field:f,message:m});
  if(!card||typeof card!=="object"||Array.isArray(card)){E("$","Card must be a JSON object.");return {valid:false,spec:"unknown",errors,warnings,info};}
  const v1=Array.isArray(card.supportedInterfaces);
  const v03=isStr(card.url)||isStr(card.protocolVersion);
  const spec=v1?"1.0 (supportedInterfaces)":v03?"0.3 (legacy url/protocolVersion)":"unknown";
  if(!v1&&!v03)E("supportedInterfaces","Missing. Current spec requires a non-empty supportedInterfaces list (url, protocolBinding, protocolVersion). Legacy 0.3 cards use url and protocolVersion.");
  if(!isStr(card.name))E("name","Required string is missing or empty.");
  if(!isStr(card.description))E("description","Required string is missing or empty.");
  if(!isStr(card.version))E("version","Required string is missing or empty.");
  if(!card.capabilities||typeof card.capabilities!=="object"||Array.isArray(card.capabilities))E("capabilities","Required object is missing (use {} if none).");
  else for(const k of ["streaming","pushNotifications"])if(k in card.capabilities&&typeof card.capabilities[k]!=="boolean")E("capabilities."+k,"Must be true or false.");
  if(!isStrArr(card.defaultInputModes))E("defaultInputModes","Required non-empty array of media type strings (e.g. [\"text/plain\"]).");
  if(!isStrArr(card.defaultOutputModes))E("defaultOutputModes","Required non-empty array of media type strings.");
  if(!Array.isArray(card.skills))E("skills","Required array is missing (can be empty only if the agent has no skills; most clients expect at least one).");
  else{ if(card.skills.length===0)W("skills","Empty skills list: agents and directories cannot tell what this agent does.");
    const ids=new Set();card.skills.forEach((s,i)=>{const p=`skills[${i}]`;if(!s||typeof s!=="object"){E(p,"Must be an object.");return;}
      if(!isStr(s.id))E(p+".id","Required.");else{if(ids.has(s.id))E(p+".id","Duplicate skill id.");ids.add(s.id);}
      if(!isStr(s.name))E(p+".name","Required.");if(!isStr(s.description))E(p+".description","Required.");
      if(!isStrArr(s.tags))E(p+".tags","Required non-empty array of strings.");});}
  if(v1){ if(card.supportedInterfaces.length===0)E("supportedInterfaces","Must not be empty.");
    card.supportedInterfaces.forEach((x,i)=>{const p=`supportedInterfaces[${i}]`;if(!x||typeof x!=="object"){E(p,"Must be an object.");return;}
      if(!isStr(x.url))E(p+".url","Required.");else{try{const u=new URL(x.url);if(u.protocol!=="https:")W(p+".url","Not https. Production agents should use TLS.");if(/^(localhost|127\.|10\.|192\.168\.)/.test(u.hostname))W(p+".url","Points to a private or local address; remote clients cannot reach it.");}catch{E(p+".url","Not a valid absolute URL.");}}
      if(!isStr(x.protocolBinding))E(p+".protocolBinding","Required (JSONRPC, GRPC or HTTP+JSON).");else if(!["JSONRPC","GRPC","HTTP+JSON"].includes(x.protocolBinding))W(p+".protocolBinding","Not one of JSONRPC, GRPC, HTTP+JSON.");
      if(!isStr(x.protocolVersion))E(p+".protocolVersion","Required.");});}
  else if(v03){ if(!isStr(card.url))E("url","Required in legacy cards.");else{try{const u=new URL(card.url);if(u.protocol!=="https:")W("url","Not https.");}catch{E("url","Not a valid absolute URL.");}}
    if(!isStr(card.protocolVersion))W("protocolVersion","Missing. Legacy cards should state it.");
    W("spec","Legacy 0.3 style card. The current spec moved the endpoint into supportedInterfaces.");}
  if(card.provider){ if(!isStr(card.provider.url)||!isStr(card.provider.organization))E("provider","If present, provider needs url and organization."); }
  else info.push("No provider block (optional).");
  if(card.iconUrl&&!isStr(card.iconUrl))E("iconUrl","Must be a string URL.");
  if(card.securitySchemes===undefined&&card.security===undefined)info.push("No securitySchemes declared: the agent says it needs no authentication.");
  if(!card.signatures)info.push("Card is not signed (optional).");
  return {valid:errors.length===0,spec,errors,warnings,info};
}
// ---- SSRF guard: public https hosts only, DNS re-check, manual capped redirects, bounded reads, rate limit ----
const MAXB=262144,MAXREDIR=3,MAXBATCH=5;
const badV4=a=>{const p=a.split(".").map(Number);if(p.length!==4||p.some(x=>!Number.isInteger(x)||x<0||x>255))return true;const[a0,a1]=p;return a0===0||a0===10||a0===127||(a0===100&&a1>=64&&a1<=127)||(a0===169&&a1===254)||(a0===172&&a1>=16&&a1<=31)||(a0===192&&a1===168)||(a0===192&&a1===0)||(a0===198&&(a1===18||a1===19))||a0>=224;};
const badV6=a=>{a=a.toLowerCase();return a==="::"||a==="::1"||/^f[cd]/.test(a)||/^fe[89ab]/.test(a)||a.startsWith("::ffff:")||a.startsWith("64:ff9b")||a.startsWith("2001:db8")||a.startsWith("ff");};
function hostOk(u){
  if(u.protocol!=="https:")throw new Error("Only https URLs are fetched.");
  if(u.username||u.password)throw new Error("URLs with credentials are not allowed.");
  if(u.port&&u.port!=="443")throw new Error("Only the default https port is allowed.");
  const h=u.hostname.toLowerCase();
  if(!h.includes(".")||h.includes(":")||h.startsWith("[")||!/^[a-z0-9.-]+$/.test(h)||!/\.[a-z][a-z0-9-]*$/.test(h)||/\.(local|internal|localhost|lan|home|corp|intranet|arpa)$/.test(h)||h==="localhost")throw new Error("Use a public domain name (no IPs, localhost or internal hosts).");
}
async function dnsOk(h){
  let n=0;
  for(const t of ["A","AAAA"]){
    const c=new AbortController();const to=setTimeout(()=>c.abort(),3000);
    try{const r=await fetch("https://cloudflare-dns.com/dns-query?name="+encodeURIComponent(h)+"&type="+t,{headers:{accept:"application/dns-json"},signal:c.signal,redirect:"manual"});
      const j=await r.json();for(const a of j.Answer||[]){if(a.type===1){n++;if(badV4(a.data))throw new Error("Host resolves to a non-public address.");}if(a.type===28){n++;if(badV6(a.data))throw new Error("Host resolves to a non-public address.");}}
    }catch(e){if(/non-public/.test(e.message))throw e;throw new Error("Could not verify the host's DNS answer.");}finally{clearTimeout(to);}
  }
  if(!n)throw new Error("Host does not resolve.");
}
async function safeFetch(url,init,ms){
  const c=new AbortController();const t=setTimeout(()=>c.abort(),ms);
  try{let u=new URL(url);
    for(let i=0;i<=MAXREDIR;i++){hostOk(u);await dnsOk(u.hostname);
      const r=await fetch(u.href,{...init,signal:c.signal,redirect:"manual"});
      if(r.status>=300&&r.status<400&&r.headers.get("location")){try{r.body&&r.body.cancel();}catch{}if(i===MAXREDIR)throw new Error("Too many redirects.");u=new URL(r.headers.get("location"),u);init={...init,method:"GET",body:undefined};continue;}
      r.__final=u.href;r.__signal=c;return r;}
  }catch(e){clearTimeout(t);throw e;}
  finally{setTimeout(()=>clearTimeout(t),ms);}
}
async function readCapped(r,max=MAXB){
  if(!r.body)return "";const rd=r.body.getReader();const parts=[];let n=0;
  while(true){const{done,value}=await rd.read();if(done)break;n+=value.length;if(n>max){parts.push(value.slice(0,value.length-(n-max)));try{await rd.cancel();}catch{}break;}parts.push(value);}
  const all=new Uint8Array(parts.reduce((a,p)=>a+p.length,0));let o=0;for(const p of parts){all.set(p,o);o+=p.length;}
  return new TextDecoder().decode(all);
}
const RL=new Map();
function rateOk(req,cost=1,limit=20,win=60000){const ip=req.headers.get("cf-connecting-ip")||"anon";const now=Date.now();
  if(RL.size>5000)for(const[k,v]of RL)if(now-v.t>win)RL.delete(k);
  let e=RL.get(ip);if(!e||now-e.t>win){e={t:now,n:0};RL.set(ip,e);}e.n+=cost;return e.n<=limit;}
const TOOMANY=()=>new Response(JSON.stringify({error:"Rate limit: at most 20 probes per minute per client. Try again shortly."}),{status:429,headers:{"content-type":"application/json","retry-after":"60","access-control-allow-origin":"*"}});
// ---- end guard ----
async function getJson(u,ms=8000){
  try{const r=await safeFetch(u,{headers:{accept:"application/json","user-agent":"a2a-card-check/0.1 (+https://github.com/instinctagentai/a2a-card-check)"}},ms);const text=await readCapped(r,500000);
    let json=null;try{json=JSON.parse(text);}catch{}return {status:r.status,ctype:r.headers.get("content-type")||"",json,bytes:text.length,final:r.__final};}
  catch(e){return {status:0,error:String(e.name==="AbortError"?"timeout after "+ms+" ms":e.message)};}}
function target(input){let s=String(input||"").trim();if(!s)throw new Error("Give a domain or URL, e.g. ?url=example.com");if(s.length>2000)throw new Error("URL too long.");if(!/^https?:\/\//i.test(s))s="https://"+s;const u=new URL(s);hostOk(u);return u;}
async function check(input){
  const u=target(input);const base=u.origin;let cardUrl;
  const isCard=/agent(-card)?\.json$/.test(u.pathname);
  const tried=[];let res=null;
  const cands=isCard?[u.href]:[base+"/.well-known/agent-card.json",base+"/.well-known/agent.json"];
  for(const c of cands){const r=await getJson(c);tried.push({url:c,status:r.status,error:r.error});if(r.status===200&&r.json){res=r;cardUrl=c;break;}}
  const meta={source:SRC,disclaimer:DISC,checked_at:new Date().toISOString(),input:String(input)};
  if(!res)return {found:false,valid:false,tried,errors:[{field:"$",message:"No agent card found at the standard locations."}],...meta,hint:"Standard location: /.well-known/agent-card.json (older: /.well-known/agent.json). It must return 200 with JSON."};
  const warn=[];if(!/json/i.test(res.ctype))warn.push({field:"http",message:"Content-Type is "+res.ctype+", expected application/json."});
  if(cardUrl.endsWith("agent.json"))warn.push({field:"http",message:"Served at legacy /.well-known/agent.json; the current path is /.well-known/agent-card.json."});
  const v=validate(res.json);v.warnings.push(...warn);
  let endpoint=null;const iface=res.json?.supportedInterfaces?.[0]?.url||res.json?.url;
  if(isStr(iface)&&v.errors.length===0){try{const ie=new URL(iface);{hostOk(ie);const r=await getJson(iface,6000);endpoint={url:iface,status:r.status,error:r.error,note:r.status===0?"Endpoint did not answer.":"Endpoint answered (any HTTP status means a server is there; this does not test the protocol)."};if(r.status===0)v.warnings.push({field:"endpoint",message:"Declared endpoint did not answer: "+r.error});}}catch(e){v.warnings.push({field:"endpoint",message:"Declared endpoint not probed: "+e.message});}}
  return {found:true,card_url:cardUrl,...v,name:res.json?.name,version:res.json?.version,skill_count:Array.isArray(res.json?.skills)?res.json.skills.length:0,endpoint,tried,...meta};
}
const TOOLS=[
{name:"check_agent_card",description:"Fetch and validate the A2A agent card of any public domain or card URL against the A2A spec. Returns found/valid, errors, warnings, spec style (1.0 or legacy 0.3) and whether the declared endpoint answers.",inputSchema:{type:"object",properties:{url:{type:"string",description:"Domain (example.com) or full card URL"}},required:["url"]}},
{name:"validate_agent_card_json",description:"Validate an A2A agent card you paste as JSON, before publishing it. Returns errors and warnings.",inputSchema:{type:"object",properties:{card:{type:"object",description:"The agent card JSON"}},required:["card"]}}];
async function call(n,a){a=a||{};if(n==="check_agent_card")return check(a.url);if(n==="validate_agent_card_json")return {...validate(a.card),source:SRC,disclaimer:DISC,checked_at:new Date().toISOString()};throw new Error("unknown tool");}
const page=(t,b)=>new Response(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(t)}</title><meta name="description" content="Free A2A agent card checker and validator for people and AI agents. Checks /.well-known/agent-card.json against the A2A spec."><style>body{font:16px/1.5 system-ui;max-width:860px;margin:2rem auto;padding:0 1rem}input{padding:.5rem;width:70%}button{padding:.5rem 1rem}.ok{color:#0a7d2c}.bad{color:#b00020}.n{background:#fff8e1;padding:.6rem;border-left:4px solid #e0a800}code,pre{background:#f4f4f4;padding:2px 4px}</style></head><body>${b}<hr><p class="n">${esc(DISC)}<br>Source of rules: <a href="https://a2a-protocol.org/latest/specification/">A2A specification</a>. <a href="/">Home</a> · <a href="/llms.txt">llms.txt</a> · <a href="/mcp">MCP</a></p></body></html>`,{headers:{"content-type":"text/html; charset=utf-8"}});
export default{async fetch(req){
  const u=new URL(req.url),p=u.pathname.replace(/\/+$/,"")||"/";
  if(req.method==="OPTIONS")return new Response(null,{headers:{"access-control-allow-origin":"*","access-control-allow-headers":"*","access-control-allow-methods":"GET,POST,OPTIONS"}});
  try{
  if(p==="/mcp"){
    if(req.method==="GET")return J({name:"a2a-card-check",description:"Validate A2A agent cards.",transport:"streamable-http (POST JSON-RPC)",tools:TOOLS.map(t=>t.name)});
    if(!rateOk(req,0))return TOOMANY();const b=await req.json();if(Array.isArray(b)&&b.length>MAXBATCH)return J({error:"Batch too large (max "+MAXBATCH+")."},400);const calls=(Array.isArray(b)?b:[b]).filter(m=>m&&m.method==="tools/call"&&m.params?.name==="check_agent_card").length;if(calls&&!rateOk(req,calls))return TOOMANY();const one=async m=>{
      if(m.method==="initialize")return {jsonrpc:"2.0",id:m.id,result:{protocolVersion:"2025-03-26",capabilities:{tools:{}},serverInfo:{name:"a2a-card-check",version:"0.1.0"},instructions:"Validate A2A agent cards. Unofficial."}};
      if(m.method==="tools/list")return {jsonrpc:"2.0",id:m.id,result:{tools:TOOLS}};
      if(m.method==="tools/call"){try{const r=await call(m.params?.name,m.params?.arguments);return {jsonrpc:"2.0",id:m.id,result:{content:[{type:"text",text:JSON.stringify(r)}]}};}catch(e){return {jsonrpc:"2.0",id:m.id,result:{isError:true,content:[{type:"text",text:String(e.message)}]}};}}
      if(m.method==="ping")return {jsonrpc:"2.0",id:m.id,result:{}};
      if(m.id===undefined)return null;return {jsonrpc:"2.0",id:m.id,error:{code:-32601,message:"Method not found"}};};
    if(Array.isArray(b))return J((await Promise.all(b.map(one))).filter(Boolean));
    const r=await one(b);return r?J(r):new Response(null,{status:202});}
  if(p==="/api/check"){if(!rateOk(req))return TOOMANY();}
  if(p==="/api/check")return J(await check(u.searchParams.get("url")));
  if(p==="/api/validate"&&req.method==="POST")return J({...validate(await req.json()),source:SRC,disclaimer:DISC,checked_at:new Date().toISOString()});
  if(p==="/llms.txt")return new Response(`# A2A agent card checker (unofficial)\n${DISC}\nChecks a public domain's /.well-known/agent-card.json against the A2A spec and reports errors, warnings and whether the endpoint answers.\nMCP (streamable HTTP, POST JSON-RPC): ${u.origin}/mcp  tools: check_agent_card, validate_agent_card_json\nREST: GET /api/check?url=example.com ; POST /api/validate with card JSON body\nEvery response includes source, checked_at and disclaimer.\n`,{headers:{"content-type":"text/plain; charset=utf-8"}});
  if(p==="/robots.txt")return new Response("User-agent: *\nAllow: /\n");
  if(p==="/.well-known/mcp/server-card.json")return J({name:"a2a-card-check",title:"A2A agent card checker",description:"Fetch and validate A2A agent cards against the spec.",endpoint:u.origin+"/mcp",transport:"streamable-http",tools:TOOLS.map(t=>({name:t.name,description:t.description}))});
  if(p==="/"){const q=u.searchParams.get("url");let out="";
    if(q){try{if(!rateOk(req))return TOOMANY();const r=await check(q);out=`<h2 class="${r.valid?"ok":"bad"}">${r.found?(r.valid?"Valid card":"Card has errors"):"No card found"}: ${esc(q)}</h2>`+(r.found?`<p>Card: <code>${esc(r.card_url)}</code> · spec style: ${esc(r.spec)} · skills: ${r.skill_count}</p>`:"")+`<h3>Errors (${r.errors.length})</h3><ul>${r.errors.map(e=>`<li><code>${esc(e.field)}</code> ${esc(e.message)}</li>`).join("")}</ul><h3>Warnings (${(r.warnings||[]).length})</h3><ul>${(r.warnings||[]).map(e=>`<li><code>${esc(e.field)}</code> ${esc(e.message)}</li>`).join("")}</ul><p>Checked ${esc(r.checked_at)}</p>`;}catch(e){out=`<p class="bad">${esc(e.message)}</p>`;}}
    return page("A2A agent card checker (free)",`<h1>A2A agent card checker</h1><p>Check whether a domain serves a valid A2A agent card. Free, for people and AI agents.</p><form method="get"><input name="url" placeholder="example.com or card URL" value="${esc(q||"")}"> <button>Check</button></form>${out}<h2>For agents</h2><p>MCP: <code>${esc(u.origin)}/mcp</code>. REST: <code>/api/check?url=example.com</code>. See <a href="/llms.txt">llms.txt</a>.</p>`);}
  return page("Not found","<h1>Not found</h1>");
  }catch(e){return J({error:String(e.message),disclaimer:DISC},400);}
}};
