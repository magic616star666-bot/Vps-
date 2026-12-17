// Dedicated eye-vps-vpc Worker ONLY. Never deploy over the original project-router Worker.
const methods = new Set(['GET','HEAD','POST','PUT','DELETE','OPTIONS','PATCH']);
const max = 2 * 1024 * 1024;
const apiPath = /^\/project-[a-f0-9-]{8,64}\//;
const fail = (text,status) => new Response(text,{status,headers:{'Cache-Control':'no-store'}});
function upstreamFailure(e, text) {
 const m=String(e?.message||'').match(/ProxyError:\s*([a-z_]{1,64})\b/i);
 const code=m?m[1].toLowerCase():'unknown_upstream';
 console.warn('EYE VPC upstream failure:',code);
 return new Response(text,{status:502,headers:{'Cache-Control':'no-store','X-Eye-Vpc-Error':code,'X-Eye-Worker-Build':'protocol3-session1-diag'}});
}
async function readBounded(request){
  if (!request.body) return new Uint8Array(0);
  const declared=request.headers.get('content-length');
  if(declared!==null&&(!/^\d+$/.test(declared)||Number(declared)>max))throw Error('limit');
  const reader=request.body.getReader(); const parts=[];let total=0;
  try{for(;;){const {done,value}=await reader.read();if(done)break;total+=value.byteLength;if(total>max){await reader.cancel();throw Error('limit');}parts.push(value);}}finally{reader.releaseLock();}
  const out=new Uint8Array(total);let offset=0;for(const p of parts){out.set(p,offset);offset+=p.byteLength;}return out;
}
const projectId=/^project-[a-f0-9-]{8,64}$/;
const hostName=/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
function sessionMap(raw){
 const map=new Map(), ids=new Set();if(raw===undefined||raw==='')return map;
 const obj=typeof raw==='string'?JSON.parse(raw):raw;
 if(!obj||typeof obj!=='object'||Array.isArray(obj)||Object.keys(obj).length>100)throw Error('Invalid session map');
 for(const [host,id] of Object.entries(obj)){
  if(host.length>253||!hostName.test(host)||/(^|\.)(workers\.dev|trycloudflare\.com|localhost|local|internal)$/.test(host)||!projectId.test(id)||ids.has(id))throw Error('Invalid session mapping');
  ids.add(id);map.set(host,id);
 }return map;
}
const validName=/^[A-Za-z0-9!#$%&'*+.^_|~-]{1,80}$/;
const validValue=/^[\x21\x23-\x2B\x2D-\x3A\x3C-\x5B\x5D-\x7E]*$/;
const cookiePrefix=id=>'__Host-eye-'+id+'-';
function inboundCookie(raw,id){
 if(!raw)return '';if(raw.length>8192)throw Error('Cookie limit');const prefix=cookiePrefix(id),out=[],seen=new Set();
 for(const part of raw.split(';')){const i=part.indexOf('=');if(i<1)continue;const name=part.slice(0,i).trim(),value=part.slice(i+1).trim();if(!name.startsWith(prefix))continue;const original=name.slice(prefix.length);if(!validName.test(original)||!validValue.test(value)||seen.has(original)||out.length>=16)throw Error('Invalid cookie');seen.add(original);out.push(original+'='+value);}
 return out.join('; ');
}
function outboundCookie(raw,id){
 if(raw.length>4096)throw Error('Cookie limit');const [pair,...attrs]=raw.split(';'), i=pair.indexOf('=');if(i<1)throw Error('Invalid cookie');const name=pair.slice(0,i).trim(),value=pair.slice(i+1).trim();if(!validName.test(name)||!validValue.test(value))throw Error('Invalid cookie');
 let lifetime='';for(const a of attrs){const v=a.trim();if(/^max-age=-?\d{1,12}$/i.test(v))lifetime='; '+v;else if(/^expires=[A-Za-z0-9 ,:-]{1,64}$/i.test(v))lifetime+='; '+v;}
 const result=cookiePrefix(id)+name+'='+value+'; Path=/; Secure; HttpOnly; SameSite=Strict'+lifetime;if(result.length>4096)throw Error('Cookie limit');return result;
}
function cookies(headers){if(!headers.has('set-cookie'))return [];if(typeof headers.getAll==='function')return headers.getAll('Set-Cookie');if(typeof headers.getSetCookie==='function')return headers.getSetCookie();throw Error('Multiple cookie API unavailable');}
function sessionHeaders(headers,request,id,u){
 if(!id)return;headers.set('X-Eye-Session-Project',id);headers.set('X-Eye-Session-Origin',u.origin);const cookie=inboundCookie(request.headers.get('cookie'),id);if(cookie)headers.set('Cookie',cookie);if(request.headers.has('origin'))headers.set('Origin',request.headers.get('origin'));
}
export default {
 async fetch(request,env){
  const u=new URL(request.url),method=request.method;
  let map;try{map=sessionMap(env.EYE_SESSION_ORIGINS);}catch{return fail('Invalid session origin configuration',503);}
  const id=map.get(u.hostname), path=id?'/'+id+u.pathname:u.pathname,api=apiPath.test(path);
  if(id){
   const origin=request.headers.get('origin'),site=request.headers.get('sec-fetch-site');
   if(u.protocol!=='https:'||u.port||(origin!==null&&origin!==u.origin)|| (site!==null&&!['same-origin','none'].includes(site)))return fail('Cross-origin session request denied',403);
   if(!['GET','HEAD','OPTIONS'].includes(method)&&origin===null&&site!==null)return fail('Session origin required',403);
  }
  const upgrade=request.headers.get('upgrade');
  if(upgrade!==null){
   if(!api||method!=='GET'||upgrade.toLowerCase()!=='websocket')return fail('Unsupported protocol upgrade',501);
   const origin=request.headers.get('origin');
   if(origin!==null&&origin!==u.origin)return fail('WebSocket origin rejected',403);
   if(request.body||request.headers.has('transfer-encoding')||!['0',null].includes(request.headers.get('content-length')))return fail('Unexpected upgrade body',400);
   if(!env.EYE_VPC_ORIGIN||typeof env.EYE_VPC_ORIGIN.fetch!=='function')return fail('VPC service binding missing',503);
   const dest=new URL('http://127.0.0.1:37045');dest.pathname=path;dest.search=u.search;
   const wsHeaders=new Headers({'Upgrade':'websocket','Connection':'Upgrade','X-Eye-Vpc-Protocol':'3','X-Eye-WebSocket-Protocol':'1'});
   for(const name of ['sec-websocket-key','sec-websocket-version','sec-websocket-protocol','authorization','origin'])if(request.headers.has(name))wsHeaders.set(name,request.headers.get(name));
   try{sessionHeaders(wsHeaders,request,id,u);}catch{return fail("Invalid session cookie",400);}
   try{
    const res=await env.EYE_VPC_ORIGIN.fetch(new Request(dest,{method:'GET',headers:wsHeaders,redirect:'manual'}));
    if(res.status===101&&res.webSocket){
     if((id&&res.headers.get('X-Eye-Session-Protocol')!=='1')||res.headers.has('set-cookie')||res.headers.has('sec-websocket-extensions'))return fail('Unexpected WebSocket response headers',502);
     return res;
    }
    return fail('Private WebSocket upgrade unavailable',502);
   }catch(e){return upstreamFailure(e,'Private WebSocket origin unreachable');}
  }
  if(!methods.has(method)||!api&&!['GET','HEAD'].includes(method))return new Response('Unsupported method',{status:405,headers:{Allow:api?'GET, HEAD, POST, PUT, DELETE, OPTIONS, PATCH':'GET, HEAD'}});
  if(!env.EYE_VPC_ORIGIN||typeof env.EYE_VPC_ORIGIN.fetch!=='function')return fail('VPC service binding missing',503);
  const origin=new URL('http://127.0.0.1:37045');origin.pathname=path;origin.search=u.search;
  const headers=new Headers({'Cache-Control':'no-cache'});
  for(const name of api?['accept','accept-language','content-type','authorization','if-match','if-none-match','last-event-id']:['accept','accept-language'])if(request.headers.has(name))headers.set(name,request.headers.get(name));
  if(api)headers.set('X-Eye-Vpc-Protocol','3');
  try{sessionHeaders(headers,request,id,u);}catch{return fail('Invalid session cookie',400);}
  let body;try{if(!['GET','HEAD'].includes(method))body=await readBounded(request);}catch{return fail('API request body too large or invalid',413);}
  try{
   const res=await env.EYE_VPC_ORIGIN.fetch(new Request(origin,{method,headers,body,redirect:'manual'}));
   const out=new Headers(res.headers);out.delete('set-cookie');out.delete('X-Eye-Session-URL');out.delete('X-Eye-Session-Protocol');
   if(id){
    if(res.headers.get('X-Eye-Session-Protocol')!=='1')return fail('Session gateway unavailable',502);
    const values=cookies(res.headers);if(values.length>16)return fail('Too many session cookies',502);
    for(const v of values)out.append('Set-Cookie',outboundCookie(v,id));
    const location=out.get('location');if(location&&(!location.startsWith('/')||location.startsWith('//')||/\\|%5c/i.test(location)))return fail('Unsafe session redirect',502);
    out.set('X-Eye-Session-Protocol','1');out.set('Referrer-Policy','no-referrer');out.set('X-Frame-Options','DENY');
   }else if(api&&res.status===200&&/^\/project-[a-f0-9-]{8,64}\/\.eye-proof-[a-f0-9-]+$/.test(path)){
    const project=path.split('/')[1];for(const [host,mapped] of map)if(project===mapped)out.set('X-Eye-Session-URL','https://'+host);
   }out.set('Cache-Control',api&&/^text\/event-stream(?:;|$)/i.test(out.get('content-type')||'')?'no-store, no-transform':'no-store');out.set('X-Content-Type-Options','nosniff');out.set('X-Eye-Vpc-Protocol','3');out.set('X-Eye-Worker-Build','protocol3-session1-diag');
   return new Response(method==='HEAD'||[204,205,304].includes(res.status)?null:res.body,{status:res.status,headers:out});
  }catch(e){return upstreamFailure(e,'Private VPC origin unreachable');}
 }
};
