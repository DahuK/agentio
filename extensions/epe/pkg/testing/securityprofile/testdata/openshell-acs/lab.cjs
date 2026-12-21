// SPDX-License-Identifier: Apache-2.0
const fs = require("node:fs")
const {execFileSync}=require("node:child_process")
const assert=require("node:assert/strict")
process.chdir(__dirname)
const sys="sandbox-traffic-system", ns="openshell-reporter-lab", serviceNs="openshell-callout-lab", svc="openshell-rest"
const read=f=>fs.readFileSync(f,"utf8").trim()
const run=(args, data)=>execFileSync("kubectl",["--request-timeout=40s",...args],{input:data,encoding:"utf8",maxBuffer:8<<20,stdio:["pipe","pipe","pipe"]})
const k=(n,...args)=>run(["-n",n,...args])
const get=(n,...args)=>JSON.parse(k(n,"get",...args,"-o","json"))
const put=(o,opts=[])=>run(["-n",o.metadata.namespace,"create","--validate=strict",...opts,"-o","name","-f","-"],JSON.stringify(o))
const ready=(n)=>assert.equal(get(sys,"namespace",n).metadata.uid,read(n+".uid"))
assert.equal(get("kube-system","cm","ack-cluster-profile").data.clusterid,process.env.cid)
const app={"app.kubernetes.io/managed-by":"openshell-callout-lab"}
const workload={"openshell.ai/test":"weekly-lab"}
const host="reports."+ns+".svc.cluster.local"
const api="agents.kruise.io/v1alpha1"
const object=(kind,name,spec,apiVersion="v1",namespace=ns)=>({apiVersion,kind,metadata:{namespace,name,labels:app},spec})
const securityContext={runAsNonRoot:true,runAsUser:1000,runAsGroup:1000,allowPrivilegeEscalation:false,capabilities:{drop:["ALL"]},seccompProfile:{type:"RuntimeDefault"}}
const resources={requests:{cpu:"100m",memory:"128Mi"},limits:{cpu:"500m",memory:"384Mi"}}
const nodeImage="docker.io/library/node@"+read("node.digest")
const profile=object("SecurityProfile","weekly-only",{
  selector:{matchLabels:workload},
  rules:[{name:"openshell-weekly",match:[{domains:[host],ports:[8080],schemes:["http"]}],actions:{httpCallout:{provider:{name:svc},request:{},failStrategy:"Block"}}}],
},api)
function setup(){
  ready(ns)
  const origin=object("Pod","reports",{automountServiceAccountToken:false,restartPolicy:"Never",activeDeadlineSeconds:3600,containers:[{name:"origin",image:nodeImage,command:["node","-e",read("origin.cjs")],securityContext:{...securityContext,readOnlyRootFilesystem:true},resources,readinessProbe:{tcpSocket:{port:8080},periodSeconds:3}}]})
  origin.metadata.labels={...app,origin:"reports"}
  const service=object("Service","reports",{selector:{origin:"reports"},ports:[{name:"http",port:8080,targetPort:8080}]})
  const tp=object("TrafficPolicy","only-reports",{selector:{matchLabels:workload},egress:{rules:[
    {action:"allow",to:[{service:{name:"reports",namespace:ns}}],ports:[{protocol:"TCP",port:8080}]},
    {action:"allow",ports:[{protocol:"UDP",port:53},{protocol:"TCP",port:53}]},{action:"reject"}]}},api)
  const sandbox=object("Sandbox","weekly",{runtimes:[{name:"agent-runtime"}],template:{
    metadata:{labels:{...workload,"alibabacloud.com/acs":"true","alibabacloud.com/compute-class":"agent-sandbox"},annotations:{"network.alibabacloud.com/network-policy-mode":"enhanced-traffic-policy"}},
    spec:{automountServiceAccountToken:false,containers:[{name:"sandbox",image:"registry-cn-hongkong.ack.aliyuncs.com/acs/code-interpreter:v1.6",command:["/bin/sleep","3600"],securityContext,resources}]}
  }},api)
  for(const o of [service,origin,tp,sandbox]) console.log(put(o).trim())
}
if(require.main === module) {
  try {
    if(process.argv[2]==="start")setup()
    if(process.argv[2]==="profile"){ready(ns);console.log(put(profile))}
    if(process.argv[2]==="save")fs.writeFileSync("profile.json",JSON.stringify(profile,null,2))
  }catch(e) {console.error(e.stderr || e.message);process.exitCode=1}
}
module.exports={get,k,run,put,ready,app,workload,host,api,object,securityContext,resources,ns,sys,serviceNs,svc,read,nodeImage,profile}
