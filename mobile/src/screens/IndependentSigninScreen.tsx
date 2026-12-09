import {useEffect,useRef,useState} from 'react';
import {AppState,StyleSheet,Text,TouchableOpacity,View} from 'react-native';
import {CameraView,useCameraPermissions} from 'expo-camera';
import DetailPage from './DetailPage';
import {reviewIndependentSignin} from '../crypto/independent-signin';
type Review=Awaited<ReturnType<typeof reviewIndependentSignin>>;
export default function IndependentSigninScreen({onClose}:{onClose:()=>void}){
 const [permission,requestPermission]=useCameraPermissions();const [scan,setScan]=useState(false),[review,setReview]=useState<Review|null>(null),[busy,setBusy]=useState(false),[done,setDone]=useState(false),[error,setError]=useState('');
 const active=useRef(true),interrupted=useRef(false),current=useRef<Review|null>(null),scanned=useRef(false),attempted=useRef(false);
 useEffect(()=>{active.current=true;const listener=AppState.addEventListener('change',state=>{if(state==='background'){interrupted.current=true;current.current?.cancel();if(active.current)setError('Test interrupted. Go back and start again.');}});return()=>{active.current=false;current.current?.cancel();listener.remove();};},[]);
 useEffect(()=>{if(!review)return;const timer=setTimeout(()=>{review.cancel();if(active.current&&!done)setError('Request expired. Start a new test on your computer.');},Math.max(0,review.expiresAt-Date.now()));return()=>clearTimeout(timer);},[review,done]);
 function close(){active.current=false;current.current?.cancel();onClose();}
 async function read(data:string){if(scanned.current)return;scanned.current=true;setScan(false);setBusy(true);try{const value=await reviewIndependentSignin(data);if(!active.current||interrupted.current){value.cancel();return;}current.current=value;setReview(value);}catch{if(active.current)setError('This test request could not be verified. Start again on your computer.');}finally{if(active.current)setBusy(false);}}
 async function approve(){if(!review||attempted.current)return;attempted.current=true;setBusy(true);try{await review.approve();if(active.current)setDone(true);}catch{if(active.current)setError('Approval was cancelled, expired, or could not reach the computer. Check the browser before starting again.');}finally{if(active.current)setBusy(false);}}
 if(scan&&permission?.granted)return <View style={{flex:1}}><CameraView style={{flex:1}} barcodeScannerSettings={{barcodeTypes:['qr']}} onBarcodeScanned={({data})=>void read(data)}/><TouchableOpacity style={styles.button} onPress={()=>setScan(false)}><Text style={styles.white}>Back</Text></TouchableOpacity></View>;
 return <DetailPage onBack={close}><Text style={styles.title}>{done?'Test sign-in approved':'Independent sign-in test'}</Text><Text style={styles.body}>This opens an empty demonstration account. It does not add a phone or change your normal Keyless account.</Text>
 {review?<><Text style={styles.body}>Website: {review.origin}{'\n'}Computer connection: {review.computer}</Text><Text style={styles.body}>Only approve if you just started this test in your computer browser.</Text></>:null}
 {error?<Text accessibilityRole="alert" style={styles.error}>{error}</Text>:done?<Text style={styles.body}>The independent website verified your phone signature. Check your computer browser.</Text>:review?<TouchableOpacity accessibilityRole="button" style={styles.button} disabled={busy||attempted.current} onPress={()=>void approve()}><Text style={styles.white}>{busy?'Approving…':'Approve with Face ID'}</Text></TouchableOpacity>:<TouchableOpacity accessibilityRole="button" style={styles.button} disabled={busy} onPress={()=>{if(permission?.granted)setScan(true);else void requestPermission().then(p=>{if(p.granted&&active.current)setScan(true);});}}><Text style={styles.white}>{busy?'Checking request…':'Scan test QR'}</Text></TouchableOpacity>}
 </DetailPage>;
}
const styles=StyleSheet.create({title:{fontSize:30,fontWeight:'700',color:'#20211D'},body:{fontSize:17,lineHeight:25,color:'#585A50',marginTop:22},button:{backgroundColor:'#20211D',padding:20,borderRadius:16,marginTop:28,alignItems:'center'},white:{color:'#fff',fontSize:17,fontWeight:'600'},error:{color:'#a32121',fontSize:16,marginTop:24}});
