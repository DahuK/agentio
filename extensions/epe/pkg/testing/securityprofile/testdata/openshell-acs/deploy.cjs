// SPDX-License-Identifier: Apache-2.0
const fs=require('node:fs')
const assert=require('node:assert/strict')
const crypto=require('node:crypto')
const {get,k,put,ready,app,serviceNs:pns,ns,svc,securityContext,resources,object,read,nodeImage}=require('./lab.cjs')
const digest=b=>crypto.createHash("sha256").update(b).digest('hex')
function cm(name,data={},immutable=true){
 return {apiVersion:'v1',kind:'ConfigMap',metadata:{name,namespace:pns,labels:app},immutable,data}
}
function create(o){console.log(put(o).trim())}
function run(){
 ready(pns)
 ready(ns)
 const sbx=get(ns,'sandbox.agents.kruise.io','weekly')
 const pod=get(ns,'pod','weekly')
 assert.equal(sbx.status.podInfo.podUID,pod.metadata.uid)
 assert.equal(sbx.metadata.uid,pod.metadata.labels["agents.kruise.io/sandbox-uid"])
 assert.equal(pod.metadata.labels['openshell.ai/test'],'weekly-lab')
 const bytes=fs.readFileSync("target/x86_64-unknown-linux-gnu/release/openshell-agentio-callout")
 const encoded=fs.readFileSync("callout.br")
 assert.deepEqual(require("node:zlib").brotliDecompressSync(encoded),bytes)
 const binary=digest(bytes)
 const chunks=[]
 const parts=[]
 for(let off=0; off<encoded.length; off+=800000){
  const part="block-"+parts.length
  const chunk=cm(svc+"-"+binary.slice(0,10)+"-"+part)
  chunk.binaryData={[part]:encoded.subarray(off,off+800000).toString("base64")}
  chunks.push(chunk)
  parts.push(part)
 }
 assert.ok(parts.length<=3)
 const settings=Object.fromEntries(["candidate.yaml","sandbox-policy.rego","front.cjs"].map(f=>[f,fs.readFileSync(f,"utf8")]))
 const files=Object.fromEntries(Object.entries(settings).map(([k,v])=>[k,digest(v)]))
 settings["manifest.json"]=JSON.stringify({binary,parts,files})
 const config=cm(svc+"-policy-"+digest(settings["manifest.json"]).slice(0,10),settings)
 const active={enabled:true,expires:Date.now()+1800000,uid:sbx.metadata.uid}
 const binding=cm(svc+"-binding",{"active.json":JSON.stringify(active)},false)
 const sel={"app.kubernetes.io/name":svc}
 const volumes=[
  {name:"policy",configMap:{name:config.metadata.name}},
  {name:"binding",configMap:{name:binding.metadata.name}},
  {name:"package",projected:{sources:chunks.map(chunk=>({configMap:{name:chunk.metadata.name}}))}},
  {name:"trust",configMap:{name:svc+"-ca"}},
  {name:"mtls",secret:{secretName:svc+"-server",defaultMode:288}},
  {name:"work",emptyDir:{sizeLimit:"16Mi"}}
 ]
 const mounts=volumes.map(({name})=>({name,mountPath:name==="policy"?"/lab":"/"+name,readOnly:name!=="work"}))
 const dep=object("Deployment",svc,{replicas:1,selector:{matchLabels:sel},revisionHistoryLimit:2,template:{
   metadata:{labels:{...sel,...app}},spec:{automountServiceAccountToken:false,enableServiceLinks:false,terminationGracePeriodSeconds:10,
    nodeSelector:{"kubernetes.io/arch":"amd64","kubernetes.io/os":"linux"},
    securityContext:{fsGroup:1000},volumes,containers:[{name:"callout",image:nodeImage,command:["node","/lab/front.cjs"],
      securityContext:{...securityContext,readOnlyRootFilesystem:true},resources,volumeMounts:mounts,
      ports:[{name:"mtls",containerPort:8443}],readinessProbe:{tcpSocket:{port:8443},periodSeconds:4,timeoutSeconds:2,failureThreshold:3},
      livenessProbe:{tcpSocket:{port:8443},periodSeconds:15,timeoutSeconds:2,initialDelaySeconds:15,failureThreshold:3}}]
   }
 }},"apps/v1",pns)
 const network=object("Service",svc,{type:"ClusterIP",selector:sel,ports:[{name:"https",port:8443,targetPort:"mtls"}]},"v1",pns)
 fs.writeFileSync("deployment.json",JSON.stringify(dep,null,2))
 fs.writeFileSync("service.json",JSON.stringify(network,null,2))
 fs.writeFileSync("manifest.json",settings['manifest.json'])
 const items=process.argv[2]==='update'?[config]:[...chunks,config,binding,network,dep]
 for (const item of items) create(item)
 if(process.argv[2]==='update')console.log(k(pns,"patch","deployment",svc,"--type=strategic","-p",JSON.stringify({spec:{template:{spec:{volumes:[volumes[0]]}}}})))
}
try{run()}catch(e){console.error((e.stderr || e.message).slice(0,400));process.exitCode=1}
