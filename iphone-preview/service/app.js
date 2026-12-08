const el=id=>document.getElementById(id);
let busy=false;
async function refresh(action){
 if(busy)return;
 busy=true;
 try{
  if(action){
   el('qr').hidden=true;
   const r=await fetch('/'+action,{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
   if(!r.ok)throw Error();
   const x=await r.json();
   if(x.image)el('qr').src=x.image;else el('qr').removeAttribute('src');
  }
  const r=await fetch('/status');if(!r.ok)throw Error();
  const x=await r.json();
  el('qr').hidden=x.state!=='waiting'||!el('qr').hasAttribute('src');
  el('state').textContent=x.account?'Signed in · Demo '+x.account:x.state==='waiting'?'Waiting for approval · QR expires after one minute':'Signed out';
 }catch{el('qr').hidden=true;el('state').textContent='Connection unavailable. Check your connection and retry.'}finally{busy=false}
}
el('start').onclick=()=>refresh('start');el('stop').onclick=()=>refresh('logout');
refresh();setInterval(()=>refresh(),2000);
