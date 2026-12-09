import DetailPage from './DetailPage';
import {useEffect,useState} from 'react';
import {SafeAreaView,ScrollView,Text,TouchableOpacity,StyleSheet} from 'react-native';
import {getKeylessIdentity} from '../crypto/identity';
import RecoveryReplacementScreen from './RecoveryReplacementScreen';
export default function RecoveryEntryScreen({onClose}:{onClose:()=>void}){
 const [ready,setReady]=useState<boolean|null>(null),[review,setReview]=useState(false);
 useEffect(()=>{let active=true;void getKeylessIdentity().then(()=>{if(active)setReady(true);}).catch(()=>{if(active)setReady(false);});return()=>{active=false;};},[]);
 if(review)return <RecoveryReplacementScreen onClose={()=>setReview(false)}/>;
 return <DetailPage onBack={onClose}>
   <Text accessibilityRole="header" style={styles.title}>Recover your access</Text>
   <Text style={styles.body}>You’ll need your saved recovery code and the computer where you started recovery.</Text>
   <Text style={styles.heading}>Keep your recovery code private</Text><Text style={styles.body}>Enter it only in the Keyless recovery setup on your computer. Don’t paste it into a setup-request field or send it in a message.</Text>
   <Text style={styles.heading}>Prepare this phone</Text><Text style={styles.body}>{ready===null?'Checking this phone’s setup…':ready?'This phone has a local key. Your computer must verify it as a replacement key and provide a recovery request before access can move.':'This phone is not prepared yet. This build needs assisted setup on your computer to prepare a replacement phone. Recovery cannot finish from this screen alone.'}</Text>
   {ready?<TouchableOpacity accessibilityRole="button" style={styles.button} onPress={()=>setReview(true)}><Text style={styles.buttonText}>Review a recovery request</Text></TouchableOpacity>:null}
   <Text style={styles.note}>Opening this screen does not change your identity or restore account access.</Text>
 </DetailPage>;
}
const styles=StyleSheet.create({page:{flex:1,backgroundColor:'#F6F6F0'},content:{padding:24},back:{minHeight:48,justifyContent:'center'},link:{fontSize:16,color:'#20211D'},title:{fontSize:32,fontWeight:'700',color:'#20211D',marginTop:20},body:{fontSize:17,lineHeight:26,color:'#585A50',marginTop:12},heading:{fontSize:20,fontWeight:'600',color:'#20211D',marginTop:28},button:{backgroundColor:'#20211D',padding:18,borderRadius:16,alignItems:'center',marginTop:28},buttonText:{fontSize:16,fontWeight:'600',color:'#FFF'},note:{fontSize:14,lineHeight:22,color:'#585A50',marginTop:22}});
