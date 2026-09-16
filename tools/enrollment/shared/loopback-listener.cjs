'use strict';
// Bind both localhost address families so Chrome cannot reach a different service
// through IPv6. Roll back the first listener if the second cannot be bound.
async function listenLoopback(createServer, port=4000) {
 const servers=[];
 const close=async()=>{await Promise.all(servers.map(server=>new Promise(resolve=>{
  server.close(()=>resolve());server.closeAllConnections?.();
 })));};
 try {
  for(const host of ['127.0.0.1','::1']) {
   const server=createServer();servers.push(server);
   await new Promise((resolve,reject)=>{
    const failed=error=>reject(error);server.once('error',failed);
    server.listen({port,host,exclusive:true,ipv6Only:true},()=>{server.removeListener('error',failed);resolve();});
   });
  }
  return {close};
 } catch(error) {await close();throw error;}
}
module.exports={listenLoopback};
