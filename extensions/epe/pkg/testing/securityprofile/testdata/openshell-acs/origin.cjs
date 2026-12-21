// SPDX-License-Identifier: Apache-2.0
const http=require("node:http")
const allowedPaths=new Set(["/team-a/weekly","/team-a/monthly","/team-b/weekly"])
http.createServer((req,res)=>{
 const id=req.headers["x-test-case"]||""
 if(!allowedPaths.has(req.url)||!/^lab-[a-z0-9-]{1,32}$/.test(id)){res.writeHead(404).end();return}
 const rec={id,method:req.method,path:req.url}
 console.log(JSON.stringify(rec))
 res.writeHead(200,{"Content-Type":"application/json"}).end(JSON.stringify(rec))
}).listen(8080,"0.0.0.0")
