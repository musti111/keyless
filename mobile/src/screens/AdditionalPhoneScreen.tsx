import DetailPage from './DetailPage';
import { useEffect, useRef, useState } from 'react';
import { ScrollView, Text, TextInput, TouchableOpacity, Switch, StyleSheet } from 'react-native';
import { reviewAdditionalPhoneRequest } from '../crypto/additional-phone-request';
import EnrollmentScannerScreen from './EnrollmentScannerScreen';
type Approval=Awaited<ReturnType<typeof reviewAdditionalPhoneRequest>>;
function isAddition(data:string){try{return data.length<=4096&&JSON.parse(data)?.type==='keyless-add-phone-request-v1';}catch{return false;}}
export default function AdditionalPhoneScreen({onClose}:{onClose:()=>void}){
 const [manual,setManual]=useState(false);
 const [input,setInput]=useState(''),[error,setError]=useState(''),[proof,setProof]=useState('');
 const [review,setReview]=useState<Approval|null>(null),[scan,setScan]=useState(false),[busy,setBusy]=useState(false),[checked,setChecked]=useState(false),[expired,setExpired]=useState(false);
 const current=useRef<Approval|null>(null),alive=useRef(true),started=useRef(false),attempted=useRef(false);
 useEffect(()=>{alive.current=true;return()=>{alive.current=false;current.current?.cancel();};},[]);
 useEffect(()=>{if(!review)return;const timer=setTimeout(()=>{review.cancel();setExpired(true);},Math.max(0,review.context.expiresAt-Date.now()));return()=>clearTimeout(timer);},[review]);
 function close(){alive.current=false;current.current?.cancel();onClose();}
 async function open(data=input){
  if(started.current)return;started.current=true;setBusy(true);
  try{const approval=await reviewAdditionalPhoneRequest(data);if(!alive.current){approval.cancel();return;}current.current=approval;setReview(approval);}
  catch{if(alive.current)setError('This request could not be verified. Close this screen and start a fresh setup on your computer.');}
  finally{if(alive.current)setBusy(false);}
 }
 async function approve(){
  if(!review||!checked||attempted.current||expired)return;attempted.current=true;setBusy(true);
  try{const result=await review.approve();if(alive.current)setProof(JSON.stringify(result));}
  catch{if(alive.current)setError('Approval did not finish. Close this screen and start a fresh setup.');}
  finally{if(alive.current)setBusy(false);}
 }
 if(scan)return <EnrollmentScannerScreen isAccepted={isAddition} onCancel={()=>setScan(false)} onScanned={data=>{setScan(false);void open(data);}}/>;
 const sponsor=review?.role==='existing-phone';
 return <DetailPage onBack={close}>
  <Text style={styles.heading}>{proof?'Phone approval ready':review?(sponsor?'Authorize another phone?':'Add this phone?'):'Add another phone'}</Text>
  <Text style={styles.body}>{proof?'Copy this signed response to the setup page on your computer. Addition is not complete until the computer confirms it.':review?(sponsor?'Your trusted phone is authorizing the new phone below. Existing phones will remain trusted.':'This phone will be added after your existing trusted phone and computer approve it.'):'Scan the add-phone request from your computer. Use the QR intended for this phone.'}</Text>
  {proof?<TextInput accessibilityLabel="Signed additional phone response" style={styles.input} value={proof} multiline editable={false} selectTextOnFocus/>:review?<>
   <Text style={styles.details}>Website: {review.context.origin}{'\n\n'}Application: {review.context.appId}{'\n\n'}Computer: {review.context.desktopDeviceId}{'\n\n'}Authorizing phone: {review.context.authorizingCredentialId}{'\n\n'}New phone: {review.candidate.credentialId}{'\n\n'}New phone fingerprint (SHA-256):{'\n'}{review.fingerprint.match(/.{8}/g)?.join(' ')}</Text>
   <Text style={styles.body}>Compare every fingerprint group with Phone identity on the new phone before approving.</Text>
   <Switch accessibilityLabel="I checked the new phone fingerprint and details" value={checked} onValueChange={setChecked} disabled={busy||expired||attempted.current}/>
   <Text>I checked the new phone fingerprint and details.</Text>
   <TouchableOpacity accessibilityRole="button" disabled={!checked||busy||expired||attempted.current} style={[styles.button,(!checked||busy||expired||attempted.current)&&styles.disabled]} onPress={()=>void approve()}><Text style={styles.white}>{busy?'Approving…':sponsor?'Authorize new phone':'Approve adding this phone'}</Text></TouchableOpacity>
  </>:<>
   <TouchableOpacity style={styles.button} disabled={started.current} onPress={()=>setScan(true)}><Text style={styles.white}>Scan add-phone QR</Text></TouchableOpacity>
   <TouchableOpacity accessibilityRole="button" accessibilityState={{expanded:manual}} style={{minHeight:48,justifyContent:'center',marginTop:20}} onPress={()=>setManual(!manual)}><Text style={{fontSize:16,color:'#595963'}}>{manual?'Hide manual request −':'Paste a request instead +'}</Text></TouchableOpacity>{manual?<>{/* Signed request, never a recovery code. */}<Text style={{fontSize:14,lineHeight:21,color:'#595963'}}>Paste the signed setup request from your computer.</Text><TextInput style={styles.input} value={input} onChangeText={setInput} editable={!started.current} multiline maxLength={4097} autoCapitalize="none" autoCorrect={false} accessibilityLabel="Signed additional phone request"/>
   <TouchableOpacity style={[styles.button,(!input.trim()||started.current)&&styles.disabled]} disabled={!input.trim()||started.current} onPress={()=>void open()}><Text style={styles.white}>{busy?'Checking…':'Review addition'}</Text></TouchableOpacity></>:null}
  </>}
  {error||expired?<Text accessibilityRole="alert" style={styles.error}>{error||'This request expired. Start a fresh setup.'}</Text>:null}
 </DetailPage>;
}
const styles=StyleSheet.create({page:{flex:1,backgroundColor:'#F7F7FA'},content:{padding:28,paddingTop:64,paddingBottom:48},heading:{fontSize:30,fontWeight:'700'},body:{fontSize:17,lineHeight:25,color:'#66666F',marginVertical:20},details:{padding:20,backgroundColor:'#FFFFFF',borderRadius:18,fontSize:17,lineHeight:25},input:{padding:16,minHeight:160,borderWidth:1,borderColor:'#DDDDDD',borderRadius:18,marginTop:20,textAlignVertical:'top'},button:{padding:18,backgroundColor:'#111111',borderRadius:18,alignItems:'center',marginTop:20},white:{color:'#FFFFFF',fontSize:17},disabled:{opacity:0.45},error:{color:'#B42318',marginTop:20},close:{padding:24,alignItems:'center'}});
