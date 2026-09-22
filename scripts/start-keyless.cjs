const fs = require('node:fs');
const path = require('node:path');
const net = require('node:net');
const { spawn, spawnSync } = require('node:child_process');
const { pathToFileURL } = require('node:url');

function services(platform, root) {
  if (platform === 'win32') return [
    { name: 'Server', folder: 'server', entry: 'src/index.ts', port: 3000 },
    { name: 'Desktop agent', folder: 'desktop', entry: 'src/web-agent.ts', port: 4100 },
    { name: 'Web Demo', folder: 'web-demo', entry: 'src/index.ts', port: 4000 },
  ].map(item => {
    const cwd = path.join(root, item.folder);
    const loader = require.resolve('tsx', { paths: [cwd] });
    if (!fs.existsSync(path.join(cwd,item.entry))) throw Error('Missing source: '+item.folder+'/'+item.entry);
    return { ...item, cwd, args: ['--import', pathToFileURL(loader).href, item.entry] };
  });
  if (platform === 'darwin') {
    const cwd = path.join(root, 'mobile');
    if (!fs.existsSync(path.join(cwd, '.env.local'))) throw Error('Configure the PC address first in mobile: node scripts/configure-server.cjs http://YOUR_PC_IP:3000');
    const cli = path.join(path.dirname(require.resolve('expo/package.json', { paths: [cwd] })), 'bin/cli');
    return [{ name: 'iPhone development server', cwd, port: 8081, args: [cli, 'start', '--dev-client', '--lan', '--port', '8081'] }];
  }
  throw Error('This launcher supports Windows and macOS.');
}

function listening(port) {
  return new Promise(resolve => {
    const socket = net.createConnection({host:'127.0.0.1',port});
    let done = false;
    const finish = value => { if(done)return; done=true; socket.destroy(); resolve(value); };
    socket.setTimeout(700,()=>finish(false));
    socket.once('connect',()=>finish(true));
    socket.once('error',()=>finish(false));
  });
}

async function main() {
  const root = path.resolve(__dirname,'..');
  const check = process.argv.includes('--check');
  const plans = services(process.platform,root);
  const occupied = [];
  for(const plan of plans) {
    const busy = await listening(plan.port);
    console.log(`[${plan.name}] port ${plan.port}: ${busy ? 'already in use' : 'available'}`);
    if(busy) occupied.push(plan.port);
  }
  if(check) { console.log('Startup files and installed dependencies found. No processes started.'); return; }
  if(occupied.length) throw Error('Stop the existing terminals using ports '+occupied.join(', ')+', then run this launcher again. No existing processes were stopped.');

  const children = new Set();
  let stopping = false;
  let monitor;
  function stop(code) {
    if(stopping)return;
    stopping = true;
    clearInterval(monitor);
    console.log('\nStopping the processes started by this launcher…');
    for(const child of children) {
      if(!child.pid || child.exitCode!==null)continue;
      if(process.platform==='win32') {
        spawnSync('taskkill',['/PID',String(child.pid),'/T','/F'],{windowsHide:true,stdio:'ignore'});
      } else {
        try { child.kill('SIGTERM'); } catch {}
      }
    }
    process.exitCode = code;
    const timer=setTimeout(()=>{
      for(const child of children) {try {child.kill('SIGKILL');} catch {}}
    },3000);
    timer.unref();
  }
  process.on('SIGINT',()=>stop(0));
  process.on('SIGTERM',()=>stop(0));
  process.on('SIGHUP',()=>stop(0));
  for(const plan of plans) {
    if(stopping)break;
    console.log(`\nStarting ${plan.name}…`);
    const interactive = process.platform==='darwin';
    const child=spawn(process.execPath,plan.args,{cwd:plan.cwd,windowsHide:true,stdio:interactive?'inherit':['ignore','pipe','pipe']});
    children.add(child);
    plan.child=child;
    if(!interactive) {
      for(const stream of [child.stdout,child.stderr]) {
        let pending='';
        stream.setEncoding('utf8');
        stream.on('data',chunk=>{
          pending+=chunk;
          const lines=pending.split('\n');pending=lines.pop();
          for(const line of lines) console.log(`[${plan.name}] ${line}`);
        });
        stream.on('end',()=>{if(pending)console.log(`[${plan.name}] ${pending}`);});
      }
    }
    child.once('error',error=>{console.error(`[${plan.name}] ${error.message}`);stop(1);});
    child.once('exit',(code,signal)=>{
      children.delete(child);
      if(!stopping) {console.error(`[${plan.name}] stopped (${signal || code}).`);stop(1);}
    });
    const deadline=Date.now()+60000;
    while(!stopping && !(await listening(plan.port))) {
      if(Date.now()>=deadline) {console.error(`[${plan.name}] did not open port ${plan.port} within 60 seconds.`);stop(1);break;}
      await new Promise(resolve=>setTimeout(resolve,300));
    }
    if(!stopping) console.log(`[${plan.name}] listening on port ${plan.port}`);
  }
  if(stopping)return;
  console.log(process.platform==='win32'
    ? '\nWindows services started. Open http://localhost:4000 in your registered Chrome profile. Open Keyless on your iPhone. The installed Release app does not need the Mac launcher.'
    : '\nExpo started. Open Keyless on your iPhone and select this development server. Keep the Windows launcher running too.');
  console.log('Keep this window open. Press Ctrl+C to stop.');
  let checking=false;
  monitor=setInterval(async()=>{
    if(checking||stopping)return;checking=true;
    try {
      for(const plan of plans) if(!(await listening(plan.port))&&!stopping) {
        console.error(`[${plan.name}] port ${plan.port} stopped responding. Restart the launcher.`);stop(1);break;
      }
    } finally {checking=false;}
  },5000);
}
if(require.main===module)main().catch(error=>{console.error('Keyless: '+error.message);process.exitCode=1;});
module.exports={services,listening};
