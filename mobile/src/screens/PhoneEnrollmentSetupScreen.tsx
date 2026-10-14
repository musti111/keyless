import HostedTestConnectionScreen from './HostedTestConnectionScreen';
import RecoveryReplacementScreen from './RecoveryReplacementScreen';
import AdditionalPhoneScreen from './AdditionalPhoneScreen';
import RecoverySetupScreen from './RecoverySetupScreen';
import { useEffect, useRef, useState } from 'react';
import { ScrollView, Text, TextInput, TouchableOpacity, StyleSheet } from 'react-native';
import EnrollmentRequestScreen, { EnrollmentDisplayRequest } from './EnrollmentRequestScreen';
import { createEnrollmentReview } from '../crypto/enrollment-review';
import EnrollmentScannerScreen from './EnrollmentScannerScreen';

export default function PhoneEnrollmentSetupScreen({onClose}:{onClose:()=>void}) {
  const review=useRef(createEnrollmentReview());
  const alive=useRef(true), opening=useRef(false);
  const [text,setText]=useState(''), [error,setError]=useState('');
  const [request,setRequest]=useState<EnrollmentDisplayRequest|null>(null);
  const [proof,setProof]=useState('');
  const [busy,setBusy]=useState(false);
  const [scanning,setScanning]=useState(false);
  const [hosted,setHosted]=useState(false);
  const [adding,setAdding]=useState(false);
  const [replacing,setReplacing]=useState(false);
  const [recovering,setRecovering]=useState(false);
  useEffect(()=>{alive.current=true;review.current=createEnrollmentReview();return ()=>{alive.current=false;review.current.cancel();};},[]);
  function close(){alive.current=false;review.current.cancel();onClose();}
  async function open(encoded=text){
    if(opening.current)return;
    opening.current=true;setBusy(true);setError('');
    try {const verified=await review.current.open(encoded);if(alive.current)setRequest(verified);}
    catch {if(alive.current)setError('This request could not be verified. Close setup and get a fresh request from your trusted computer.');}
    finally {if(alive.current)setBusy(false);}
  }
  if(hosted)return <HostedTestConnectionScreen onClose={close}/>;
  if(adding)return <AdditionalPhoneScreen onClose={close}/>;
  if(replacing)return <RecoveryReplacementScreen onClose={close}/>;
  if(recovering)return <RecoverySetupScreen onClose={close}/>;
  if(scanning)return <EnrollmentScannerScreen onCancel={()=>setScanning(false)} onScanned={data=>{setScanning(false);setText(data);void open(data);}}/>;
  async function approve(transactionId:string){
    setBusy(true);
    try {const result=await review.current.approve(transactionId);if(alive.current)setProof(result);}
    finally {if(alive.current)setBusy(false);}
  }
  if(request&&!proof)return <EnrollmentRequestScreen key={request.transactionId} request={request}
    stage={busy?'approving':'review'} onApprove={approve} onCancel={close} onDone={close}/>;
  return <ScrollView style={styles.page} contentContainerStyle={styles.content} keyboardShouldPersistTaps="handled">
    <Text style={styles.heading} accessibilityRole="header">{proof?'Phone approval ready':'Review phone setup'}</Text>
    <Text style={styles.body}>{proof
      ? 'Your phone signed this setup request. Copy the response below to the local Keyless setup terminal. Enrollment is not complete until the computer finishes its checks.'
      : 'Scan the setup QR from your computer, or paste its signed request below. Keyless will verify it before asking you to approve.'}</Text>
    {!proof&&!request?<TouchableOpacity style={styles.button} disabled={opening.current} onPress={()=>setHosted(true)} accessibilityRole="button"><Text style={styles.buttonText}>Hosted test connection</Text></TouchableOpacity>:null}
    {!proof&&!request?<TouchableOpacity style={styles.button} disabled={opening.current} onPress={()=>setAdding(true)}><Text style={styles.buttonText}>Add another phone</Text></TouchableOpacity>:null}
    {!proof&&!request?<TouchableOpacity style={styles.button} disabled={opening.current} onPress={()=>setRecovering(true)} accessibilityRole="button"><Text style={styles.buttonText}>Set up recovery</Text></TouchableOpacity>:null}
    {!proof&&!request?<TouchableOpacity style={styles.button} disabled={opening.current} onPress={()=>setReplacing(true)} accessibilityRole="button"><Text style={styles.buttonText}>Recover onto this phone</Text></TouchableOpacity>:null}
    {!proof ? <TouchableOpacity style={[styles.button,opening.current&&styles.disabled]} disabled={opening.current} onPress={()=>setScanning(true)} accessibilityRole="button"><Text style={styles.buttonText}>Scan setup QR</Text></TouchableOpacity>:null}
    {proof ? <TextInput style={styles.input} value={proof} multiline editable={false} selectTextOnFocus accessibilityLabel="Signed phone setup response"/>
      : <TextInput style={styles.input} value={text} onChangeText={setText} multiline maxLength={4097} editable={!opening.current}
        autoCorrect={false} autoCapitalize="none" accessibilityLabel="Signed computer setup request"/>}
    {error?<Text style={styles.error} accessibilityRole="alert">{error}</Text>:null}
    {!proof ? <TouchableOpacity style={[styles.button,(opening.current||!text.trim())&&styles.disabled]}
      disabled={opening.current||!text.trim()} onPress={()=>void open()} accessibilityRole="button"><Text style={styles.buttonText}>{busy?'Checking…':'Review setup'}</Text></TouchableOpacity>:null}
    <TouchableOpacity style={styles.close} onPress={close} accessibilityRole="button"><Text>{proof?'Close':'Cancel setup'}</Text></TouchableOpacity>
  </ScrollView>;
}
const styles=StyleSheet.create({page:{flex:1,backgroundColor:'#F7F7FA'},content:{padding:28,paddingTop:64,paddingBottom:48},
 heading:{fontSize:32,fontWeight:'700',color:'#111111'},body:{fontSize:17,lineHeight:25,color:'#66666F',marginTop:20},
 input:{minHeight:200,marginTop:24,padding:16,borderWidth:1,borderColor:'#DDDDDD',borderRadius:18,backgroundColor:'#FFFFFF',textAlignVertical:'top'},
 button:{padding:18,backgroundColor:'#111111',borderRadius:18,alignItems:'center',marginTop:24},buttonText:{color:'#FFFFFF',fontSize:17,fontWeight:'600'},
 close:{padding:24,alignItems:'center'},disabled:{opacity:0.45},error:{color:'#B42318',marginTop:16,fontSize:16}});
