import DetailPage from './DetailPage';
import { getKeylessIdentity } from '../crypto/identity';
import { useEffect, useRef, useState } from 'react';
import { ScrollView, Text, TextInput, TouchableOpacity, Switch, StyleSheet } from 'react-native';
import { reviewRecoveryReplacementRequest } from '../crypto/recovery-replacement';
import EnrollmentScannerScreen from './EnrollmentScannerScreen';
type Approval = Awaited<ReturnType<typeof reviewRecoveryReplacementRequest>>;
function isRecovery(data: string) { try { return data.length <= 4096 && JSON.parse(data)?.type === 'keyless-recovery-replacement-request-v1'; } catch { return false; } }
export default function RecoveryReplacementScreen({ onClose }: { onClose: () => void }) {
  const [candidate, setCandidate] = useState('');
  useEffect(() => { let active = true; void getKeylessIdentity().then(value => { if (active) setCandidate(JSON.stringify(value)); }).catch(() => { if (active) setError('Could not load this phone identity.'); }); return () => { active = false; }; }, []);
  const [manual,setManual]=useState(false);
  const [input, setInput] = useState(''), [error, setError] = useState(''), [proof, setProof] = useState('');
  const [review, setReview] = useState<Approval | null>(null), [scan, setScan] = useState(false), [busy, setBusy] = useState(false), [checked, setChecked] = useState(false), [expired, setExpired] = useState(false);
  const current = useRef<Approval | null>(null), alive = useRef(true), started = useRef(false), attempted = useRef(false);
  useEffect(() => { alive.current = true; return () => { alive.current = false; current.current?.cancel(); }; }, []);
  useEffect(() => { if (!review) return; const timer = setTimeout(() => { review.cancel(); setExpired(true); }, Math.max(0, review.context.expiresAt - Date.now())); return () => clearTimeout(timer); }, [review]);
  function close() { alive.current = false; current.current?.cancel(); onClose(); }
  async function open(data = input) {
    if (started.current) return; started.current = true; setBusy(true);
    try { const approval = await reviewRecoveryReplacementRequest(data); if (!alive.current) { approval.cancel(); return; } current.current = approval; setReview(approval); }
    catch { if (alive.current) setError('This recovery request could not be verified. Go back and start again on your computer.'); }
    finally { if (alive.current) setBusy(false); }
  }
  async function approve() {
    if (!review || !checked || attempted.current || expired) return; attempted.current = true; setBusy(true);
    try { const result = await review.approve(); if (alive.current) setProof(JSON.stringify(result)); }
    catch { if (alive.current) setError('Approval did not finish. Go back and start a fresh setup.'); }
    finally { if (alive.current) setBusy(false); }
  }
  if (scan) return <EnrollmentScannerScreen isAccepted={isRecovery} onCancel={() => setScan(false)} onScanned={data => { setScan(false); void open(data); }} />;
  return <DetailPage onBack={close}>
    <Text style={styles.heading} accessibilityRole="header">{proof ? 'Recovery approval ready' : review ? 'Recover onto this phone?' : 'Recover onto this phone'}</Text>
    <Text style={styles.body}>{proof ? 'Copy this signed approval to the browser setup page. Save the recovery code shown in your computer terminal. Recovery is not enabled until the computer confirms it.' : review ? 'This replaces your lost phone with this phone and blocks the lost phone’s website access. Only approve if you started this setup. Your computer will require your saved recovery code and issue a new one.' : 'Scan the recovery setup QR shown on your computer. First copy this phone’s public identity to the computer terminal. Verify the computer under Computer setup trust before scanning.'}</Text>
    {!review && !proof ? <TextInput style={styles.input} value={candidate} multiline editable={false} selectTextOnFocus accessibilityLabel="New phone public identity" /> : null}
    {proof ? <TextInput style={styles.input} value={proof} multiline editable={false} selectTextOnFocus accessibilityLabel="Signed recovery approval" /> : review ? <>
      <Text style={styles.details}>Website: {review.context.origin}{'\n\n'}Application: {review.context.appId}{'\n\n'}Computer: {review.context.desktopDeviceId}</Text>
      <Switch accessibilityLabel="I started recovery setup and will keep the code safe" value={checked} onValueChange={setChecked} disabled={busy || expired || attempted.current} />
      <Text style={styles.body}>I started recovery and want this phone to replace the lost phone.</Text>
      <TouchableOpacity accessibilityRole="button" style={[styles.button, (!checked || busy || expired || attempted.current) && styles.disabled]} disabled={!checked || busy || expired || attempted.current} onPress={() => void approve()}><Text style={styles.white}>{busy ? 'Approving…' : 'Approve replacement phone'}</Text></TouchableOpacity>
    </> : <>
      <TouchableOpacity accessibilityRole="button" style={styles.button} disabled={started.current} onPress={() => setScan(true)}><Text style={styles.white}>Scan recovery QR</Text></TouchableOpacity>
      <TouchableOpacity accessibilityRole="button" accessibilityState={{expanded:manual}} style={{minHeight:48,justifyContent:'center',marginTop:20}} onPress={()=>setManual(!manual)}><Text style={{fontSize:16,color:'#595963'}}>{manual?'Hide manual request −':'Paste a request instead +'}</Text></TouchableOpacity>{manual?<>{/* Signed request, never a recovery code. */}<Text style={{fontSize:14,lineHeight:21,color:'#595963'}}>Paste the signed setup request from your computer.</Text><TextInput style={styles.input} value={input} onChangeText={setInput} editable={!started.current} multiline maxLength={4097} autoCapitalize="none" autoCorrect={false} accessibilityLabel="Signed recovery setup request" />
      <TouchableOpacity accessibilityRole="button" style={[styles.button, (!input.trim() || started.current) && styles.disabled]} disabled={!input.trim() || started.current} onPress={() => void open()}><Text style={styles.white}>{busy ? 'Checking…' : 'Review recovery setup'}</Text></TouchableOpacity></>:null}
    </>}
    {error || (expired && !proof) ? <Text accessibilityRole="alert" style={styles.error}>{error || 'This request expired. Start a fresh setup.'}</Text> : null}
  </DetailPage>;
}
const styles = StyleSheet.create({ page: { flex: 1, backgroundColor: '#F7F7FA' }, content: { padding: 28, paddingTop: 64, paddingBottom: 48 }, heading: { fontSize: 30, fontWeight: '700' }, body: { fontSize: 17, lineHeight: 25, color: '#66666F', marginVertical: 20 }, details: { padding: 20, backgroundColor: '#FFFFFF', borderRadius: 18, fontSize: 17, lineHeight: 25, marginBottom: 24 }, input: { padding: 16, minHeight: 160, borderWidth: 1, borderColor: '#DDDDDD', borderRadius: 18, marginTop: 20, textAlignVertical: 'top' }, button: { padding: 18, backgroundColor: '#111111', borderRadius: 18, alignItems: 'center', marginTop: 20 }, white: { color: '#FFFFFF', fontSize: 17 }, disabled: { opacity: 0.45 }, error: { color: '#B42318', marginTop: 20 }, close: { padding: 24, alignItems: 'center' } });
