'use strict';
const assert=require('node:assert/strict'),http=require('node:http');
const {listenLoopback}=require('../shared/loopback-listener.cjs');
(async()=>{
 const servers=[];
 const listeners=await listenLoopback(()=>{const server=http.createServer();servers.push(server);return server;},0);
 assert.deepEqual(servers.map(s=>s.address().address),['127.0.0.1','::1']);
 await listeners.close();assert(servers.every(s=>!s.listening));
 const busy=http.createServer();await new Promise(resolve=>busy.listen({host:'::1',port:0,ipv6Only:true},resolve));
 const port=busy.address().port,attempt=[];
 try{
  await assert.rejects(listenLoopback(()=>{const server=http.createServer();attempt.push(server);return server;},port),{code:'EADDRINUSE'});
  assert(attempt.every(server=>!server.listening));assert(busy.listening);
 }finally{await new Promise(resolve=>busy.close(resolve));}
 console.log('PASS: IPv4 and IPv6 bind only loopback; IPv6 conflict rolls back setup listeners and preserves the existing service.');
})().catch(error=>{console.error(error);process.exitCode=1;});
