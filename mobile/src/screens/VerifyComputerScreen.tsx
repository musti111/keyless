import { useEffect, useRef, useState } from 'react';
import { ActivityIndicator, ScrollView, StyleSheet, Switch, Text, TouchableOpacity, View } from 'react-native';
import { desktopAuthorityFingerprint, provisionEnrollmentAuthority } from '../crypto/enrollment-authority';
import { LocalEnrollmentAuthority } from '../crypto/enrollment-request';

type Props = {
  authority: LocalEnrollmentAuthority;
  onDone: () => void;
  onCancel: () => void;
};

// Mount only through explicit computer-trust setup, never on normal sign-in.
export default function VerifyComputerScreen(props: Props) {
  const [authority] = useState(() => Object.freeze({...props.authority}));
  const [fingerprint, setFingerprint] = useState('');
  const [checked, setChecked] = useState(false);
  const [stage, setStage] = useState<'loading'|'review'|'saving'|'saved'|'failed'>('loading');
  const [error, setError] = useState('');
  const locked = useRef(false);
  const alive = useRef(true);
  const changed = (['desktopDeviceId','publicKey','appId','origin'] as const)
    .some(field => authority[field] !== props.authority[field]);
  useEffect(() => {
    alive.current = true;
    desktopAuthorityFingerprint(authority).then(value => {
      if (alive.current) { setFingerprint(value); setStage('review'); }
    }).catch(() => {
      if (alive.current) { setError('This computer’s details could not be checked. Cancel setup and try again.'); setStage('failed'); }
    });
    return () => { alive.current = false; };
  }, [authority]);
  const disabled = changed || !checked || stage !== 'review' || locked.current;
  async function save() {
    if (disabled) return;
    locked.current = true;
    setStage('saving');
    try {
      // The user explicitly attests to comparing the entire computed fingerprint
      // with the independent local desktop display. No QR/API fingerprint used.
      await provisionEnrollmentAuthority(authority, fingerprint);
      if (alive.current) setStage('saved');
    } catch {
      if (alive.current) {
        setStage('failed');
        setError('Computer trust could not be confirmed. Existing trust may already be saved. Close setup and check before trying again.');
      }
    }
  }
  return (
    <ScrollView style={styles.container} contentContainerStyle={styles.content}>
      <View style={styles.icon}><Text style={styles.iconText}>K</Text></View>
      <Text style={styles.heading} accessibilityRole="header">{stage === 'saved' ? 'Computer verified' : 'Verify your computer'}</Text>
      <Text style={styles.body}>{stage === 'saved'
        ? 'This phone has saved the computer’s public key for setup requests. Phone enrollment is a separate step.'
        : 'Check these details against the Keyless setup terminal you opened on your computer.'}</Text>
      <View style={styles.card}>
        <Text style={styles.label}>Website</Text><Text style={styles.value} selectable>{authority.origin}</Text>
        <Text style={styles.label}>Application</Text><Text style={styles.value}>{authority.appId}</Text>
        <Text style={styles.label}>Computer ID</Text><Text style={styles.value} selectable>{authority.desktopDeviceId}</Text>
        <Text style={styles.label}>Public-key fingerprint (SHA-256 of SPKI)</Text>
        {stage === 'loading' ? <ActivityIndicator /> : <Text style={styles.fingerprint}>{fingerprint.match(/.{8}/g)?.join(' ')}</Text>}
      </View>
      {changed ? <Text style={styles.error} accessibilityRole="alert">Computer details changed. Cancel and start a new setup.</Text> : null}
      {error ? <Text style={styles.error} accessibilityRole="alert">{error}</Text> : null}
      {stage === 'review' && !changed ? <>
        <Text style={styles.body}>Every group above must match the fingerprint in your computer’s local terminal. Check the website and computer ID too. Cancel if anything differs.</Text>
        <View style={styles.confirm}>
          <Switch value={checked} onValueChange={setChecked} accessibilityLabel="I compared every fingerprint group and the website and computer details with my local Keyless terminal" />
          <Text style={styles.confirmText}>I checked all the details and every fingerprint group. They match.</Text>
        </View>
      </> : null}
      {stage === 'saved' ? <TouchableOpacity style={styles.button} onPress={props.onDone} accessibilityRole="button"><Text style={styles.buttonText}>Done</Text></TouchableOpacity>
        : <>
          <TouchableOpacity style={[styles.button, disabled && styles.disabled]} disabled={disabled} onPress={save}
            accessibilityRole="button" accessibilityState={{disabled, busy:stage==='saving'}}>
            {stage === 'saving' ? <ActivityIndicator color="#FFFFFF" /> : <Text style={styles.buttonText}>Trust this computer for setup</Text>}
          </TouchableOpacity>
          <TouchableOpacity style={styles.cancel} disabled={stage==='saving'} onPress={() => { locked.current=true; props.onCancel(); }} accessibilityRole="button"
            accessibilityState={{disabled:stage==='saving'}}><Text style={styles.body}>Cancel setup</Text></TouchableOpacity>
        </>}
    </ScrollView>
  );
}

const styles = StyleSheet.create({
  container:{flex:1,backgroundColor:'#F7F7FA'},content:{padding:28,paddingTop:64,paddingBottom:48},
  icon:{width:64,height:64,borderRadius:18,backgroundColor:'#111111',alignItems:'center',justifyContent:'center'},
  iconText:{fontSize:30,fontWeight:'700',color:'#FFFFFF'},heading:{fontSize:34,fontWeight:'700',marginTop:28,color:'#111111'},
  body:{fontSize:17,lineHeight:25,color:'#66666F',marginTop:16},card:{backgroundColor:'#FFFFFF',padding:20,borderRadius:22,marginTop:24},
  label:{fontSize:13,color:'#66666F',marginTop:14},value:{fontSize:17,color:'#111111',marginTop:6},
  fingerprint:{fontFamily:'monospace',fontSize:18,lineHeight:29,marginTop:12,color:'#111111'},
  confirm:{flexDirection:'row',alignItems:'center',gap:12,marginTop:20},confirmText:{flex:1,fontSize:16,lineHeight:23,color:'#111111'},
  button:{backgroundColor:'#111111',borderRadius:18,padding:18,alignItems:'center',marginTop:28,minHeight:58},
  buttonText:{color:'#FFFFFF',fontSize:17,fontWeight:'600'},disabled:{opacity:0.45},cancel:{alignItems:'center',padding:12},
  error:{color:'#B42318',fontSize:16,lineHeight:23,marginTop:18},
});
