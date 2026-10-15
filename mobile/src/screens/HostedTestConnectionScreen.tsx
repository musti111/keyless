import HostedRecoverySetupScreen from './HostedRecoverySetupScreen';
import { runHostedBrowserSignin } from '../crypto/hostedBrowserSignin';
import * as SecureStore from 'expo-secure-store';
import { runHostedPhoneProof } from '../crypto/hostedPhoneProof';
import { useEffect, useRef, useState } from 'react';
import { ActivityIndicator, TextInput, ScrollView, StyleSheet, Text, TouchableOpacity } from 'react-native';
import { checkHostedTestHealth } from '../api/hostedTestHealth';

export default function HostedTestConnectionScreen({ onClose }: { onClose: () => void }) {
  const [recoveryOpen,setRecoveryOpen]=useState(false);
  const [phase, setPhase] = useState<'ready' | 'checking' | 'success' | 'failed'>('ready');
  const [proof, setProof] = useState<'ready' | 'checking' | 'success' | 'failed'>('ready');
  const [browserCode,setBrowserCode]=useState(''), [browserResult,setBrowserResult]=useState(''), [phoneKey,setPhoneKey]=useState('');
  const [browserBusy,setBrowserBusy]=useState(false);
  useEffect(()=>{let active=true;void SecureStore.getItemAsync('keyless_public_key').then(key=>{if(active)setPhoneKey(key||'No existing phone key');}).catch(()=>{});return()=>{active=false;};},[]);
  const alive = useRef(true), request = useRef<AbortController | null>(null);
  useEffect(() => { alive.current = true; return () => { alive.current = false; request.current?.abort(); }; }, []);
  function close() { alive.current = false; request.current?.abort(); onClose(); }
  async function check() {
    if (request.current) return;
    const controller = new AbortController(); request.current = controller; setPhase('checking');
    const timeout = setTimeout(() => controller.abort(), 15000);
    try { await checkHostedTestHealth(controller.signal); if (alive.current) setPhase('success'); }
    catch { if (alive.current) setPhase('failed'); }
    finally { clearTimeout(timeout); request.current = null; }
  }
  async function approveProof() {
    if(request.current)return;
    const controller=new AbortController();request.current=controller;setProof('checking');
    const timer=setTimeout(()=>controller.abort(),60000);
    try{await runHostedPhoneProof(controller.signal);if(alive.current)setProof('success');}
    catch{if(alive.current)setProof('failed');}
    finally{clearTimeout(timer);request.current=null;}
  }
  async function approveBrowser() {
    if(request.current)return;
    const controller=new AbortController();request.current=controller;setBrowserBusy(true);setBrowserResult('Verifying request and asking for Face ID…');
    const timer=setTimeout(()=>controller.abort(),60000);
    try{await runHostedBrowserSignin(browserCode.trim().toLowerCase(),controller.signal);if(alive.current)setBrowserResult('Browser approval verified. Return to the browser for your disposable account.');}
    catch{if(alive.current)setBrowserResult('Test did not finish. Check the configured phone key, then start a NEW request in your browser.');}
    finally{clearTimeout(timer);request.current=null;if(alive.current)setBrowserBusy(false);}
  }
  if(recoveryOpen)return <HostedRecoverySetupScreen onClose={()=>setRecoveryOpen(false)} />;
  return <ScrollView style={styles.page} contentContainerStyle={styles.content}>
    <Text style={styles.label}>HOSTED TEST</Text>
    <Text accessibilityRole="header" style={styles.heading}>Check connection</Text>
    <Text style={styles.body}>Check whether this iPhone can reach the Keyless test server over HTTPS.</Text>
    <Text selectable style={styles.address}>keyless-authority-test.onrender.com</Text>
    <Text style={styles.body}>This check does not sign you in, enroll your phone or change your account.</Text>
    <Text accessibilityLiveRegion="polite" style={styles.result}>
      {phase === 'checking' ? 'Connecting…' : phase === 'success' ? 'Connected to the test server.' : phase === 'failed' ? 'Could not confirm the connection. Check your internet connection and try again.' : 'Ready to test.'}
    </Text>
    {phase === 'checking' && <ActivityIndicator accessibilityLabel="Checking connection" />}
    <TouchableOpacity accessibilityRole="button" disabled={phase === 'checking' || proof === 'checking'} accessibilityState={{ disabled: phase === 'checking' || proof === 'checking' }} onPress={() => void check()} style={[styles.button, phase === 'checking' && styles.disabled]}>
      <Text style={styles.buttonText}>{phase === 'checking' ? 'Checking…' : 'Check connection'}</Text>
    </TouchableOpacity>
    <Text style={styles.body}>Optional signature test: sends your public key and asks for biometric approval. This proves possession of your phone key; it does not sign in or enroll this phone.</Text>
    <Text accessibilityLiveRegion="polite" style={styles.result}>{proof==='checking'?'Verifying server and requesting approval…':proof==='success'?'Phone signature verified. The signed server confirmation also passed. No account access was granted.':proof==='failed'?'Signature test did not finish. You can try again.':'Ready for signature test.'}</Text>
    <TouchableOpacity accessibilityRole="button" disabled={proof==='checking'||phase==='checking'} accessibilityState={{disabled:proof==='checking'||phase==='checking'}} onPress={()=>void approveProof()} style={[styles.button,(proof==='checking'||phase==='checking')&&styles.disabled]}><Text style={styles.buttonText}>Approve signature test</Text></TouchableOpacity>
    <Text accessibilityRole="header" style={styles.heading}>Browser sign-in test</Text>
    <Text style={styles.body}>Open /browser-test on the test server in your browser and start a request. Enter its code below. Only approve a request you started yourself. This opens an empty disposable account for that browser.</Text>
    <TextInput accessibilityLabel="Browser request code" value={browserCode} onChangeText={setBrowserCode} editable={!browserBusy} autoCapitalize="none" autoCorrect={false} maxLength={16} placeholder="16-character code" style={styles.address} />
    <TouchableOpacity accessibilityRole="button" disabled={browserBusy||proof==='checking'||phase==='checking'} onPress={()=>void approveBrowser()} style={styles.button}><Text style={styles.buttonText}>{browserBusy?'Approving…':'Approve test browser'}</Text></TouchableOpacity>
    <Text accessibilityLiveRegion="polite" style={styles.result}>{browserResult}</Text>
    <Text style={styles.body}>Public phone key for configuring this disposable test:</Text><Text selectable style={styles.address}>{phoneKey}</Text>
    <TouchableOpacity accessibilityRole="button" disabled={browserBusy||proof==='checking'||phase==='checking'} onPress={()=>setRecoveryOpen(true)} style={styles.button}><Text style={styles.buttonText}>Disposable recovery setup</Text></TouchableOpacity>
    <TouchableOpacity accessibilityRole="button" onPress={close} style={styles.close}><Text style={styles.body}>Close</Text></TouchableOpacity>
  </ScrollView>;
}
const styles = StyleSheet.create({ page: { flex: 1, backgroundColor: '#F7F7FA' }, content: { padding: 28, paddingTop: 64, paddingBottom: 48 }, label: { fontSize: 15, color: '#555' }, heading: { marginTop: 16, fontSize: 32, fontWeight: '700', color: '#111' }, body: { marginTop: 20, fontSize: 18, lineHeight: 27, color: '#444' }, address: { marginTop: 24, fontSize: 17, color: '#111' }, result: { marginTop: 28, fontSize: 19, lineHeight: 28, color: '#111' }, button: { marginTop: 28, padding: 20, borderRadius: 18, backgroundColor: '#111', alignItems: 'center' }, buttonText: { color: '#FFF', fontSize: 18, fontWeight: '600' }, disabled: { opacity: 0.45 }, close: { padding: 20, alignItems: 'center' } });
