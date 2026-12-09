import HostedTestConnectionScreen from './HostedTestConnectionScreen';
import RecoveryReplacementScreen from './RecoveryReplacementScreen';
import AdditionalPhoneScreen from './AdditionalPhoneScreen';
import RecoverySetupScreen from './RecoverySetupScreen';
import { useEffect, useRef, useState } from 'react';
import { SafeAreaView, View, ScrollView, Text, TextInput, TouchableOpacity, StyleSheet } from 'react-native';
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
  const [manual,setManual]=useState(false), [tools,setTools]=useState(false);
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
  return <SafeAreaView style={styles.page}><ScrollView contentContainerStyle={styles.content} keyboardShouldPersistTaps="handled">
    <TouchableOpacity style={styles.back} onPress={close} accessibilityRole="button"><Text style={styles.link}>← Back</Text></TouchableOpacity>
    <Text style={styles.heading} accessibilityRole="header">{proof?'Finish on your computer':'Set up Keyless'}</Text>
    <Text style={styles.body}>{proof
      ? 'Your phone has approved the request. Copy this response to the Keyless setup window on your computer to finish. Setup is not complete yet.'
      : 'Open Keyless setup on your computer, then scan the QR code shown there.'}</Text>
    {proof ? <TextInput style={styles.input} value={proof} multiline editable={false} selectTextOnFocus accessibilityLabel="Phone setup response"/> : <>
      <View style={styles.card}>
        <Text style={styles.cardTitle}>Connect this phone</Text>
        <Text style={styles.hint}>1. Open setup on your computer.{'\n'}2. Scan its QR code.{'\n'}3. Review the details before approving.</Text>
        <TouchableOpacity style={[styles.button,opening.current&&styles.disabled]} disabled={opening.current} onPress={()=>setScanning(true)} accessibilityRole="button"><Text style={styles.buttonText}>Scan QR code</Text></TouchableOpacity>
        <TouchableOpacity style={styles.secondary} disabled={opening.current} onPress={()=>setManual(!manual)} accessibilityRole="button" accessibilityState={{expanded:manual}}><Text style={styles.link}>{manual?'Hide manual entry':'Can’t scan? Enter manually'}</Text></TouchableOpacity>
        {manual ? <>
          <Text style={styles.hint}>Paste the full setup request from your computer here. This is the request text, not a terminal command or recovery code.</Text>
          <TextInput style={styles.input} value={text} onChangeText={setText} multiline maxLength={4097} editable={!opening.current} placeholder="Paste setup request" autoCorrect={false} autoCapitalize="none" accessibilityLabel="Setup request from computer"/>
          <TouchableOpacity style={[styles.button,(opening.current||!text.trim())&&styles.disabled]} disabled={opening.current||!text.trim()} onPress={()=>void open()} accessibilityRole="button"><Text style={styles.buttonText}>{busy?'Checking request…':'Review request'}</Text></TouchableOpacity>
        </> : null}
      </View>
      {error?<Text style={styles.error} accessibilityRole="alert">{error}</Text>:null}
      <Text style={styles.section} accessibilityRole="header">Phones & recovery</Text>
      <View style={styles.card}>
        <TouchableOpacity style={styles.row} disabled={opening.current} onPress={()=>setAdding(true)} accessibilityRole="button"><Text style={styles.cardTitle}>Add another phone ›</Text><Text style={styles.hint}>Approve an additional phone for your account.</Text></TouchableOpacity>
        <TouchableOpacity style={styles.row} disabled={opening.current} onPress={()=>setRecovering(true)} accessibilityRole="button"><Text style={styles.cardTitle}>Set up recovery ›</Text><Text style={styles.hint}>Prepare a way back in if you lose your phone.</Text></TouchableOpacity>
        <TouchableOpacity style={styles.row} disabled={opening.current} onPress={()=>setReplacing(true)} accessibilityRole="button"><Text style={styles.cardTitle}>Recover access ›</Text><Text style={styles.hint}>Use recovery to move access to this phone.</Text></TouchableOpacity>
      </View>
      <TouchableOpacity style={styles.secondary} onPress={()=>setTools(!tools)} accessibilityRole="button" accessibilityState={{expanded:tools}}><Text style={styles.link}>{tools?'Hide test tools':'Test tools'}</Text></TouchableOpacity>
      {tools?<View style={styles.card}><Text style={styles.hint}>Connection and approval checks for the disposable test account.</Text><TouchableOpacity style={styles.secondary} disabled={opening.current} onPress={()=>setHosted(true)} accessibilityRole="button"><Text style={styles.link}>Open hosted tests ›</Text></TouchableOpacity></View>:null}
    </>}
    <TouchableOpacity style={styles.close} onPress={close} accessibilityRole="button"><Text style={styles.link}>{proof?'Done':'Back to home'}</Text></TouchableOpacity>
  </ScrollView></SafeAreaView>;
}
const styles=StyleSheet.create({
 page:{flex:1,backgroundColor:'#F6F6F0'},content:{padding:24,paddingBottom:36},back:{paddingVertical:12,alignSelf:'flex-start'},
 heading:{fontSize:32,fontWeight:'700',color:'#20211D',marginTop:12},body:{fontSize:17,lineHeight:25,color:'#616358',marginTop:14},
 card:{backgroundColor:'#FFF',borderWidth:1,borderColor:'#DEDFD5',borderRadius:22,padding:20,marginTop:20},
 cardTitle:{fontSize:18,fontWeight:'600',color:'#20211D'},hint:{fontSize:15,lineHeight:23,color:'#616358',marginTop:8},
 section:{fontSize:21,fontWeight:'700',color:'#20211D',marginTop:28},row:{paddingVertical:14},
 input:{minHeight:150,marginTop:16,padding:16,borderWidth:1,borderColor:'#DDD',borderRadius:16,backgroundColor:'#FFF',textAlignVertical:'top'},
 button:{padding:18,backgroundColor:'#20211D',borderRadius:16,alignItems:'center',marginTop:20},buttonText:{color:'#FFF',fontSize:17,fontWeight:'600'},
 secondary:{paddingVertical:16,alignItems:'center'},link:{fontSize:16,color:'#44444C'},close:{padding:24,alignItems:'center'},disabled:{opacity:0.45},error:{color:'#B42318',marginTop:16,fontSize:16}
});
