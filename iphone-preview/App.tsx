import {useState,useRef,useEffect} from 'react';
import {AppState,SafeAreaView,Text,Pressable,ScrollView} from 'react-native';
import {CameraView,useCameraPermissions} from 'expo-camera';
import * as Auth from 'expo-local-authentication';
import * as Store from 'expo-secure-store';
import {createKeylessIdentity,hasKeylessIdentity} from './src/crypto/identity';
import {toByteArray,fromByteArray} from 'base64-js';
import nacl from 'tweetnacl';
import {origin} from './origin';

export default function App(){
 const [permission,ask]=useCameraPermissions();
 const [scan,setScan]=useState(false),[request,setRequest]=useState(''),[message,setMessage]=useState(''),[busy,setBusy]=useState(false);
 const [approvedAccount,setApprovedAccount]=useState('');
 const lock=useRef(false),scanning=useRef(false),epoch=useRef(0);
 useEffect(()=>{
  const listener=AppState.addEventListener('change',state=>{
   if(state==='background'){epoch.current++;scanning.current=false;setScan(false);setRequest('');setMessage('');}
  });
  return ()=>listener.remove();
 },[]);
 function validate(data:string){
  if(data.length>512)throw Error();
  const x=JSON.parse(data);
  if(x.type!=='keyless-empty-beta-v1'||x.origin!==origin||typeof x.nonce!=='string'||!/^[a-f0-9]{64}$/.test(x.nonce)||!Number.isSafeInteger(x.until)||x.until<=Date.now()||x.until>Date.now()+65000||JSON.stringify({type:x.type,origin,nonce:x.nonce,until:x.until})!==data)throw Error();
  return x;
 }
 async function approve(){
  if(lock.current)return;
  lock.current=true;setBusy(true);
  const token=epoch.current;
  function check(){if(token!==epoch.current)throw Error();return validate(request);}
  try{
   check();
   const result=await Auth.authenticateAsync({promptMessage:'Sign in to the empty Keyless demo',disableDeviceFallback:true,fallbackLabel:''});
   if(!result.success){setMessage('Approval cancelled.');return;}
   check();
   if(!await hasKeylessIdentity()&&await Store.getItemAsync('keyless_private_key'))throw Error();
   const identity=await createKeylessIdentity();
   check();
   const value=await Store.getItemAsync('keyless_private_key');
   if(!value)throw Error();
   const bytes=toByteArray(value);
   let signature:string;
   try{check();signature=fromByteArray(nacl.sign.detached(new TextEncoder().encode(request),bytes));}finally{bytes.fill(0);}
   const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),10000);
   try{
    const r=await fetch(origin+'/approve',{method:'POST',credentials:'omit',redirect:'error',signal:controller.signal,headers:{'Content-Type':'application/json'},body:JSON.stringify({nonce:check().nonce,key:identity.publicKey,signature})});
    if(!r.ok||r.url!==origin+'/approve')throw Error();
    const x=await r.json();
    if(typeof x.account!=='string'||!/^[a-f0-9]{16}$/.test(x.account))throw Error();
    setApprovedAccount(x.account);
   }finally{clearTimeout(timer);}
  }catch{setMessage('Could not confirm sign-in. Check the browser before trying again.');}
  finally{lock.current=false;setBusy(false);setRequest('');}
 }
 async function camera(){
  setMessage('');
  try{if(permission?.granted||(await ask()).granted){scanning.current=true;setScan(true);}else setMessage('Allow camera access in Settings to scan.');}catch{setMessage('Camera unavailable.');}
 }
 function button(label:string,action:()=>void){
  return <Pressable accessibilityRole="button" disabled={busy} onPress={action} style={{padding:18,marginTop:14,backgroundColor:'white',borderRadius:16}}><Text style={{textAlign:'center',fontSize:17,fontWeight:'600'}}>{label}</Text></Pressable>;
 }
 return <SafeAreaView style={{flex:1,backgroundColor:'#091938'}}><ScrollView contentContainerStyle={{padding:26}}>
  <Text style={{color:'white',fontSize:28,fontWeight:'700'}}>Keyless Beta</Text>
  {approvedAccount?<>
   <Text accessibilityRole="header" style={{color:'white',fontSize:34,fontWeight:'700',marginTop:60}}>Sign-in approved</Text>
   <Text style={{color:'white',fontSize:19,lineHeight:27,marginVertical:18}}>Continue in your computer browser.</Text>
   <Text selectable style={{color:'#caddff',fontSize:17}}>Demo {approvedAccount}</Text>
   {button('Done',()=>{setApprovedAccount('');setMessage('');})}
  </>:scan?<CameraView style={{height:390,marginTop:24}} barcodeScannerSettings={{barcodeTypes:['qr']}} onBarcodeScanned={({data})=>{
   if(!scanning.current)return;scanning.current=false;setScan(false);
   try{validate(data);setRequest(data);}catch{setMessage('Invalid or expired QR. Request a new one.');}
  }}/>:<>
   <Text style={{color:'white',fontSize:34,fontWeight:'700',marginTop:60}}>{request?'Sign in to the demo?':'Try a sign-in'}</Text>
   <Text selectable style={{color:'#caddff',fontSize:17,marginVertical:22}}>{origin}</Text>
   <Text style={{color:'white',fontSize:17,lineHeight:25}}>{request?'Only approve a QR you requested in your own browser. Approval opens an empty account there.':'Open this address on your computer and select Show QR code. Your first approval creates a demo identity on this phone. There is no recovery for this beta.'}</Text>
   {message?<Text accessibilityRole="alert" style={{color:'white',marginVertical:22,fontSize:17}}>{message}</Text>:null}
   {request?button(busy?'Checking…':'Approve with Face ID',approve):button('Scan QR code',camera)}
  </>}
  {scan||request?button('Cancel',()=>{scanning.current=false;setScan(false);setRequest('');}):null}
 </ScrollView></SafeAreaView>;
}
