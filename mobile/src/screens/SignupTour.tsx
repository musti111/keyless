import KeylessIcon from './KeylessIcon';
import { useRef, useState } from 'react';
import { SafeAreaView, ScrollView, StyleSheet, Text, TouchableOpacity, View } from 'react-native';
import { StatusBar } from 'expo-status-bar';
import * as LocalAuth from 'expo-local-authentication';

const steps = [
  { label: 'YOUR IDENTITY', title: 'One simple way\nto prove it’s you.', body: 'Keyless uses this iPhone to confirm your choices. Your private key stays on your phone.', action: 'Continue' },
  { label: 'FACE ID', title: 'A quick look.\nThat’s all it takes.', body: 'Try biometric approval on this phone. You’ll see the request details before approving a sign-in.', action: 'Try biometrics' },
  { label: 'RECOVERY', title: 'Stay prepared for\nthe unexpected.', body: 'After pairing, set up a recovery code with your computer so you can recover access on a new phone.', action: 'Finish setup' },
];

export default function SignupTour({ onFinish, onBack }: { onFinish: () => Promise<void>; onBack: () => void }) {
  const [index, setIndex] = useState(0);
  const [message, setMessage] = useState('');
  const [busy, setBusy] = useState(false);
  const lock = useRef(false);
  const step = steps[index];
  async function finish() {
    if (lock.current) return;
    lock.current = true; setBusy(true); setMessage('');
    try { await onFinish(); }
    catch { setMessage('Setup did not finish. Unlock your phone and try again.'); }
    finally { lock.current = false; setBusy(false); }
  }
  async function next() {
    if (lock.current) return;
    if (index === 2) { await finish(); return; }
    if (index === 1) {
      lock.current = true; setBusy(true);
      try {
        if (!await LocalAuth.isEnrolledAsync()) { setMessage('Set up biometrics in iPhone Settings, or skip this introduction.'); return; }
        const result = await LocalAuth.authenticateAsync({ promptMessage: 'Try Keyless biometric approval', disableDeviceFallback: true });
        if (!result.success) { setMessage('You can try again or skip this introduction.'); return; }
      } catch { setMessage('Biometric verification is unavailable. Try again or skip.'); return; }
      finally { lock.current = false; setBusy(false); }
    }
    setMessage(''); setIndex(index + 1);
  }
  return <SafeAreaView style={s.page}><StatusBar style="light"/><ScrollView contentContainerStyle={s.content}>
    <View style={s.bar}><View style={{flexDirection:"row",alignItems:"center",gap:7}}><KeylessIcon name="Brand" color="white"/><Text style={s.brand}>Keyless</Text></View><TouchableOpacity disabled={busy} accessibilityRole="button" onPress={finish} style={s.small}><Text style={s.soft}>Skip</Text></TouchableOpacity></View>
    <View style={s.art}>{index === 0 ? <View style={s.card}><View style={s.avatar}><Text style={s.white}>ID</Text></View><Text style={s.name}>Your identity</Text><Text style={s.caption}>Personal identity</Text></View> :
      index === 1 ? <View accessible={false} style={s.face}><KeylessIcon name="Face" size={60} color="#A4C1AC"/><View style={{height:1,width:96,backgroundColor:"#799582",marginTop:6}}/></View> :
      <View style={s.chain}>{(['Phone','Contacts','Key'] as const).map(icon=><View key={icon} style={s.tile}><KeylessIcon name={icon} size={26} color="#A4C1AC"/></View>)}</View>}</View>
    <Text style={s.eyebrow}>{step.label}</Text><Text accessibilityRole="header" style={s.title}>{step.title}</Text><Text style={s.body}>{step.body}</Text>
    {!!message && <Text accessibilityRole="alert" style={s.body}>{message}</Text>}
    <View accessibilityLabel={`Introduction step ${index+2} of 4`} style={s.dots}>{[0,1,2,3].map(n=><View key={n} style={[s.dot,n===index+1&&s.active]}/>)}</View>
    <TouchableOpacity accessibilityRole="button" style={s.button} disabled={busy} onPress={next}><Text style={s.buttonText}>{busy?'Checking…':step.action}</Text><Text>→</Text></TouchableOpacity>
    <TouchableOpacity accessibilityRole="button" style={s.small} disabled={busy} onPress={()=>{setMessage('');if(index===0)onBack();else setIndex(index-1);}}><Text style={s.soft}>Back</Text></TouchableOpacity>
  </ScrollView></SafeAreaView>;
}
const s=StyleSheet.create({
 page:{flex:1,backgroundColor:'#131410'},content:{flexGrow:1,paddingHorizontal:24,paddingBottom:10},bar:{minHeight:56,flexDirection:'row',alignItems:'center',justifyContent:'space-between'},brand:{color:'white',fontSize:19,fontWeight:'700'},small:{minHeight:44,justifyContent:'center',alignItems:'center',paddingHorizontal:8},soft:{color:'#D0D1C7',fontSize:14},art:{flexGrow:1,minHeight:200,alignItems:'center',justifyContent:'center'},card:{width:225,minHeight:142,padding:21,borderRadius:18,backgroundColor:'#ECEDE5',transform:[{rotate:'-3deg'}]},avatar:{backgroundColor:'#20211C',width:42,height:42,borderRadius:21,alignItems:'center',justifyContent:'center'},white:{color:'white',fontWeight:'700'},name:{color:'#161713',fontWeight:'700',fontSize:18,marginTop:19},caption:{color:'#54564E',fontSize:12,marginTop:4},face:{alignItems:'center',justifyContent:'center',height:148,width:132,borderRadius:42,borderWidth:1,borderColor:'#687E6B',backgroundColor:'#21241F'},faceMark:{color:'#AAC8B3',fontSize:25},chain:{flexDirection:'row',gap:12},tile:{borderRadius:18,width:60,height:60,backgroundColor:'#262822',alignItems:'center',justifyContent:'center'},eyebrow:{color:'#BEC3B5',fontSize:11,letterSpacing:1.5},title:{color:'white',fontSize:34,fontWeight:'500',lineHeight:38,letterSpacing:-1.3,marginVertical:12},body:{color:'#CCCCBF',fontSize:16,lineHeight:23},dots:{marginTop:36,marginBottom:14,flexDirection:'row',gap:5},dot:{width:18,height:3,borderRadius:2,backgroundColor:'#43443D'},active:{backgroundColor:'#AAC8B3'},button:{minHeight:52,borderRadius:14,backgroundColor:'white',paddingHorizontal:18,flexDirection:'row',alignItems:'center',justifyContent:'space-between'},buttonText:{color:'#131410',fontWeight:'600',fontSize:17}
});
