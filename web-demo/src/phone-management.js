'use strict';
const list=document.getElementById('phones'),status=document.getElementById('status'),refresh=document.getElementById('refresh'),logout=document.getElementById('logout'),signin=document.getElementById('signin');
let busy=false,epoch=0;
function text(tag,value,className){const element=document.createElement(tag);element.textContent=value;if(className)element.className=className;return element;}
function clear(){list.replaceChildren();logout.hidden=true;signin.hidden=false;}
async function load(){
  if(busy||logout.disabled)return;busy=true;refresh.disabled=true;const current=epoch;
  try{
    const response=await fetch('/api/phones',{cache:'no-store',credentials:'same-origin'});
    if(current!==epoch)return;
    if(response.status===401){clear();status.textContent='Sign in to view your phone settings.';return;}
    if(!response.ok)throw Error('Phone settings could not be checked. Try again.');
    const data=await response.json();if(current!==epoch)return;
    list.replaceChildren();signin.hidden=true;logout.hidden=false;
    data.phones.forEach((phone,index)=>{
      const card=text('article','','phone'),details=text('div','');
      details.append(text('h2',phone.current?'This phone':'Phone '+(index+1)),text('p',phone.credentialId,'identity'),text('p',phone.recoveryEnabled?'Recovery code is set up':'Recovery code is not set up','recovery'));
      card.append(details,text('span',phone.status==='revoked'?'Blocked':'Trusted',phone.status==='revoked'?'badge revoked':'badge'));list.append(card);
    });
    status.textContent=data.testMode?'Test mode — showing temporary phone settings.':'Up to date · '+data.scope;
  }catch(error){if(current===epoch){clear();status.textContent=error.message;}}
  finally{busy=false;refresh.disabled=false;}
}
logout.addEventListener('click',async()=>{
  epoch++;logout.disabled=true;
  try{const response=await fetch('/api/logout',{method:'POST',credentials:'same-origin'});if(!response.ok)throw Error('Sign-out failed. Try again.');clear();status.textContent='Signed out.';}
  catch(error){status.textContent=error.message;}finally{logout.disabled=false;}
});
refresh.addEventListener('click',()=>void load());
document.addEventListener('visibilitychange',()=>{if(!document.hidden)void load();});
setInterval(()=>{if(!document.hidden&&!logout.hidden)void load();},15000);
void load();
