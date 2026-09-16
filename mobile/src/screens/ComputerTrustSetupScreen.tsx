import { useState } from 'react';
import { ScrollView, Text, TextInput, TouchableOpacity, StyleSheet } from 'react-native';
import VerifyComputerScreen from './VerifyComputerScreen';
import { LocalEnrollmentAuthority } from '../crypto/enrollment-request';
import { desktopAuthorityFingerprint } from '../crypto/enrollment-authority';

export default function ComputerTrustSetupScreen({onClose}:{onClose:()=>void}) {
  const [text,setText]=useState('');
  const [authority,setAuthority]=useState<LocalEnrollmentAuthority|null>(null);
  const [error,setError]=useState('');
  const [busy,setBusy]=useState(false);
  async function review() {
    if (busy) return;
    setBusy(true);setError('');
    try {
      if (text.length>4096) throw Error();
      const parsed=JSON.parse(text);
      if (parsed.type!=='keyless-local-authority-transfer-v1' ||
          Object.keys(parsed).sort().join(',')!=='authority,type') throw Error();
      const value=parsed.authority;
      if (!value || Object.keys(value).sort().join(',')!=='appId,desktopDeviceId,origin,publicKey') throw Error();
      await desktopAuthorityFingerprint(value);
      setAuthority(Object.freeze({...value}));
    } catch { setError('This is not a valid computer setup transfer. Use the public setup details exported locally from your computer.'); }
    finally { setBusy(false); }
  }
  if (authority) return <VerifyComputerScreen authority={authority} onDone={onClose} onCancel={onClose}/>;
  return <ScrollView style={styles.page} contentContainerStyle={styles.content} keyboardShouldPersistTaps="handled">
    <Text style={styles.heading} accessibilityRole="header">Computer setup trust</Text>
    <Text style={styles.body}>This prototype setup step verifies your computer for future phone enrollment. It does not pair the computer or sign you in.</Text>
    <Text style={styles.body}>Paste the public setup transfer exported from your computer. You will compare its fingerprint with your local terminal on the next screen.</Text>
    <TextInput style={styles.input} multiline value={text} onChangeText={setText} maxLength={4097}
      autoCorrect={false} autoCapitalize="none" editable={!busy} accessibilityLabel="Public computer setup transfer"/>
    {error ? <Text style={styles.error} accessibilityRole="alert">{error}</Text>:null}
    <TouchableOpacity style={styles.button} disabled={busy||!text.trim()} onPress={review} accessibilityRole="button">
      <Text style={styles.buttonText}>{busy?'Checking…':'Review computer'}</Text>
    </TouchableOpacity>
    <TouchableOpacity style={styles.cancel} onPress={onClose} accessibilityRole="button"><Text>Cancel setup</Text></TouchableOpacity>
  </ScrollView>;
}
const styles=StyleSheet.create({page:{flex:1,backgroundColor:'#F7F7FA'},content:{padding:28,paddingTop:64},
 heading:{fontSize:32,fontWeight:'700',color:'#111111'},body:{fontSize:17,lineHeight:25,color:'#66666F',marginTop:20},
 input:{minHeight:180,marginTop:24,padding:16,borderWidth:1,borderColor:'#DDDDDD',borderRadius:18,backgroundColor:'#FFFFFF',textAlignVertical:'top'},
 button:{padding:18,backgroundColor:'#111111',borderRadius:18,alignItems:'center',marginTop:24},buttonText:{color:'#FFFFFF',fontSize:17,fontWeight:'600'},
 cancel:{padding:24,alignItems:'center'},error:{color:'#B42318',marginTop:16,fontSize:16}});
