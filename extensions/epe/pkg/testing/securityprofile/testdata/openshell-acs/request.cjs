// SPDX-License-Identifier: Apache-2.0
const {ns,host,ready,k,get}=require('./lab.cjs')
const assert=require('node:assert/strict')
const fs=require('fs')
const id=process.argv[2]
assert.match(id,/^[a-z0-9-]{1,19}$/)
ready(ns)
const pod=get(ns,'pod','weekly')
const s=get(ns,'sandbox.agents.kruise.io','weekly')
assert.equal(pod.metadata.uid,s.status.podInfo.podUID)
assert.equal(pod.metadata.labels['agents.kruise.io/sandbox-uid'],s.metadata.uid)
const guest=String.raw`
const http = require("node:http")
const [host,id,mode] = process.argv.slice(1)
const queries=(mode==="check"||mode==="restored")?[["GET","/team-a/weekly"],["GET","/team-a/monthly"],["GET","/team-b/weekly"],["POST","/team-a/weekly"],["GET","/team-a/weekly"]]:[["GET","/team-a/weekly"],["GET","/team-a/monthly"]]
async function main() {
 for(const [index,[method,path]] of queries.entries()) {
  const marker="lab-"+id+"-"+index
  const row=await new Promise((ok,fail)=>{
   const q=http.request({hostname:host,port:8080,path,method,agent:false,headers:{"X-Test-Case":marker,"X-Team":"team-b"}},res=>{
    let buf=""
    res.on('data',data=>{buf+=data.toString().slice(0,512)})
    res.on('end',()=>{let origin=false;try{origin=JSON.parse(buf).id===marker}catch{};ok({id:marker,method,path,status:res.statusCode,origin})})
   });q.setTimeout(9000,()=>q.destroy(new Error("request timeout")));q.on("error",fail);q.end()
  })
  console.log(JSON.stringify(row))
 }
}
main().catch(e=>{console.error(e.message);process.exitCode=1})
`
const out=k(ns,'exec','weekly','-c','sandbox','--','node','-e',guest,host,id,process.argv[3] || 'base')
process.stdout.write(out)
const rows=out.trim().split('\n').map(x=>JSON.parse(x))
const receipts=k(ns,'logs','reports','-c','origin').trim().split('\n').filter(x=>x.startsWith('{')).map(x=>JSON.parse(x)).filter(r=>r.id.startsWith("lab-"+id+"-"))
console.log('origin hits',receipts.length)
fs.writeFileSync('run-'+id+'.json',JSON.stringify({rows,receipts},null,2))
assert.deepEqual(receipts.map(x=>x.id),rows.filter(r=>r.origin).map(r=>r.id))
if(process.argv[3]==='check') {
 assert.deepEqual(rows.map(x=>x.status),[200,403,403,403,200])
 assert.deepEqual(receipts.map(x=>x.path),["/team-a/weekly","/team-a/weekly"])
} else if(process.argv[3]==='revoked'){
 assert.deepEqual(rows.map(x=>x.status),[403,403])
 assert.equal(receipts.length,0)
} else if(process.argv[3]==='restored'){
 assert.deepEqual(rows.map(x=>x.status),[200,200,200,200,200])
 assert.equal(receipts.length,5)
} else { assert.equal(receipts.length,2);assert.deepEqual(rows.map(x=>x.status),[200,200]) }
