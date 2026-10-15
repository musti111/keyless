import { useEffect, useRef, useState } from 'react';
import { ScrollView, Text, TextInput, TouchableOpacity, StyleSheet } from 'react-native';
import { reviewHostedRecoverySetup } from '../crypto/hostedRecoverySetup';
type Review = Awaited<ReturnType<typeof reviewHostedRecoverySetup>>;
export default function HostedRecoverySetupScreen({onClose}:{onClose:()=>void}){
 const [input,setInput]=useState(''),[message,setMessage]=useState(''),[proof,setProof]=useState(''),[review,setReview]=useState<Review|null>(null),[busy,setBusy]=useState(false);
 const active=useRef(true),current=useRef<Review|null>(null),working=useRef(false);
 useEffect(()=>()=>{active.current=false;current.current?.cancel();},[]);
 function close(){active.current=false;current.current?.cancel();onClose();}
 async function inspect(){if(working.current)return;working.current=true;setBusy(true);setMessage('Checking the signed test request…');
  try{current.current?.cancel();const next=await reviewHostedRecoverySetup(input);if(!active.current){next.cancel();return;}current.current=next;setReview(next);setMessage('Verified request for the disposable test account. Confirm you started this recovery setup on your computer.');}
  catch{if(active.current)setMessage('Request could not be verified. Get a fresh request from the test setup terminal.');}
  finally{working.current=false;if(active.current)setBusy(false);}
 }
 async function approve(){if(working.current||!current.current)return;working.current=true;setBusy(true);
  try{const result=await current.current.approve();if(active.current){setProof(JSON.stringify(result));setMessage('Phone proofs ready. Copy this response into the test setup terminal. Recovery is not enabled until the terminal confirms it.');}}
  catch{if(active.current){setReview(null);setMessage('Approval did not finish. Start a fresh test setup.');}}
  finally{working.current=false;if(active.current)setBusy(false);}
 }
 return <ScrollView contentContainerStyle={styles.page}><Text style={styles.title}>Disposable recovery setup</Text>
  <Text style={styles.body}>This enables recovery only for the hosted test account. Save its separate TEST recovery code on your computer. Never enter your live recovery code here.</Text>
  {!review&&!proof&&<><TextInput accessibilityLabel="Signed disposable recovery request" multiline value={input} onChangeText={setInput} autoCapitalize="none" autoCorrect={false} maxLength={8192} style={styles.input}/><TouchableOpacity disabled={busy||!input.trim()} onPress={()=>void inspect()} style={styles.button}><Text style={styles.buttonText}>Review test setup</Text></TouchableOpacity></>}
  <Text accessibilityLiveRegion="polite" style={styles.body}>{message}</Text>
  {review&&!proof&&<><Text style={styles.body}>Account: {review.authorityScope.scope}{'\n'}Expires: {new Date(review.context.expiresAt).toLocaleTimeString()}</Text><TouchableOpacity disabled={busy} onPress={()=>void approve()} style={styles.button}><Text style={styles.buttonText}>Approve test recovery</Text></TouchableOpacity></>}
  {!!proof&&<TextInput accessibilityLabel="Signed test recovery response" value={proof} editable={false} multiline selectTextOnFocus style={styles.input}/>}
  <TouchableOpacity onPress={close} style={styles.button}><Text style={styles.buttonText}>Close</Text></TouchableOpacity></ScrollView>;
}
const styles=StyleSheet.create({page:{padding:28,paddingTop:64,paddingBottom:48,backgroundColor:'#F7F7FA'},title:{fontSize:30,fontWeight:'700'},body:{fontSize:17,lineHeight:26,marginTop:20},input:{minHeight:160,marginTop:24,padding:14,borderWidth:1,borderColor:'#777',borderRadius:12},button:{marginTop:24,padding:20,borderRadius:16,backgroundColor:'#111'},buttonText:{color:'#fff',fontSize:18,textAlign:'center'}});
