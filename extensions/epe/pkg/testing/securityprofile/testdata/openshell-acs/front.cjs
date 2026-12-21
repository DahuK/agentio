// SPDX-License-Identifier: Apache-2.0
// Isolated lab only. TLS terminates here. All policy decisions use the local
// Rust evaluator. This process has no service account, tokens or cloud API.
const fs=require('node:fs')
const crypto=require('node:crypto')
const https=require('node:https')
const {spawn}=require('node:child_process')
const read=p=>fs.readFileSync(p)
const manifest=JSON.parse(read('/lab/manifest.json'))
const parts=manifest.parts.map(name=>read('/package/'+name))
const executable=require('node:zlib').brotliDecompressSync(Buffer.concat(parts),{maxOutputLength:64000000})
if(crypto.createHash('sha256').update(executable).digest('hex')!==manifest.binary) throw new Error('binary digest mismatch')
for (const [file,sha] of Object.entries(manifest.files)) {
 if(crypto.createHash('sha256').update(read('/lab/'+file)).digest('hex')!==sha)throw new Error('input digest mismatch')
}
fs.writeFileSync('/work/adapter',executable,{mode:0o500})
const engine=spawn('/work/adapter',[],{stdio:['ignore','pipe','inherit'],env:{TOKIO_WORKER_THREADS:'2'}})
engine.on('exit',()=>process.exit(1))
const deny={action:'respond',reason:'openshell_unbound',response:{statusCode:403}}
const origin='reports.openshell-reporter-lab.svc.cluster.local'
let budget=0
const transport={
 key:read('/mtls/tls.key'),cert:read('/mtls/tls.crt'),ca:read('/trust/ca.crt'),
 minVersion:'TLSv1.2',requestCert:true,rejectUnauthorized:true,
 handshakeTimeout:4000,requestTimeout:4000,headersTimeout:4000,maxHeaderSize:8192
}
const server=https.createServer(transport,async(req,res)=>{
 if(!req.socket.authorized || req.socket.getPeerCertificate().subject?.CN!=='openshell-rest-epe'){res.writeHead(403).end();return}
 if(req.method!=='POST' || req.url!=='/callout'){res.writeHead(404).end();return}
 if(budget>=12){res.writeHead(503).end();return}
 budget++
 try {
  let size=0
  const parts=[]
  for await(const b of req){size+=b.length;if(size>16384){res.writeHead(413).end();return}parts.push(b)}
  const body=Buffer.concat(parts)
  const call=JSON.parse(body)
  // The installed EPE uses the 0.1 source/policy envelope. Do not trust
  // user-supplied HTTP fields as a substitute for the gateway's source.
  const w=call?.source, p=call?.policy, r=call?.request
  const b=JSON.parse(read('/binding/active.json'))
  const sandboxUID=w?.labels?.['agents.kruise.io/sandbox-uid']
  const flags={
   active:b.enabled===true&&Number.isSafeInteger(b.expires)&&Date.now()<b.expires,
   version:call?.version==='0.1',phase:call?.phase==='request',
   namespace:w?.namespace==='openshell-reporter-lab',workload:w?.pod==='weekly',
   uidMatch:typeof b.uid==='string'&&b.uid.length>0&&sandboxUID===b.uid,
   selected:w?.labels?.['openshell.ai/test']==='weekly-lab',
   scope:p?.scope==='openshell-reporter-lab/weekly-only',
   rule:p?.rule==='openshell-weekly'&&p?.ordinal===0,
   origin:r?.host===origin&&r?.port===8080&&r?.scheme==='http',
   minimal:!!r && Object.keys(r).every(key=>['id','scheme','method','host','port','path','rawQuery','contentType'].includes(key)) &&
    Object.keys(call).sort().join(',')==='phase,policy,request,source,version',
   noQuery:r?.rawQuery==='',
   request:typeof r?.method==='string'&&typeof r?.path==='string'
  }
  const bound=Object.values(flags).every(Boolean)
  let decision=deny
  if(bound){
   const input={subject:{workload:{namespace:w.namespace},sandbox:{uid:sandboxUID}},
    request:{method:r.method,path:r.path,authority:r.host+':'+r.port,scheme:r.scheme}}
   const result=await fetch("http://127.0.0.1:18080/callout",{method:"POST",redirect:"error",body:JSON.stringify(input),headers:{"content-type":"application/json"},signal:AbortSignal.timeout(950)})
   if(result.status!==200)throw new Error("evaluator unavailable")
   decision=await result.json()
   if(decision.action!=='continue' && !(decision.action==='respond'&&decision.response?.statusCode===403)) throw new Error("invalid decision")
  }
  const record={mtls:true,bound,decision:decision.action}
  if(!bound)record.flags=flags
  else {
    record.operation=['GET','POST'].includes(r.method)?r.method:'other'
    record.target=['/team-a/weekly','/team-a/monthly','/team-b/weekly'].includes(r.path)?r.path:'other'
  }
  console.log(JSON.stringify(record))
  res.writeHead(200,{'content-type':'application/json','cache-control':'no-store'}).end(JSON.stringify({version:'0.1',...decision}))
 }catch{console.error('invalid invocation or unavailable evaluator');res.writeHead(503).end()}
 finally{budget--}
})
server.maxConnections=32
server.keepAliveTimeout=10000
engine.stdout.once('data',chunk=>{
 if (chunk.toString().trim()!=='http://127.0.0.1:18080/callout')process.exit(1)
 server.listen(8443,'0.0.0.0',()=>console.log('OpenShell evaluator ready with required client certificates'))
})
process.on('SIGTERM',()=>{server.close();engine.kill();process.exit(0)})
