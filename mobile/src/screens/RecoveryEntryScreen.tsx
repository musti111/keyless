import {useEffect,useState} from 'react';
import {SafeAreaView,ScrollView,Text,TouchableOpacity,StyleSheet} from 'react-native';
import {getKeylessIdentity} from '../crypto/identity';
import RecoveryReplacementScreen from './RecoveryReplacementScreen';
export default function RecoveryEntryScreen({onClose}:{onClose:()=>void}){
 const [ready,setReady]=useState<boolean|null>(null),[review,setReview]=useState(false);
 useEffect(()=>{let active=true;void getKeylessIdentity().then(()=>{if(active)setReady(true);}).catch(()=>{if(active)setReady(false);});return()=>{active=false;};},[]);
 if(review)return <RecoveryReplacementScreen onClose={()=>setReview(false)}/>;
 return <SafeAreaView style={styles.page}><ScrollView contentContainerStyle={styles.content}>
   <TouchableOpacity accessibilityRole="button" style={styles.back} onPress={onClose}><Text style={styles.link}>← Back</Text></TouchableOpacity>
   <Text accessibilityRole="header" style={styles.title}>Recover your access</Text>
   <Text style={styles.body}>You’ll need your saved recovery code and the computer where you started recovery.</Text>
   <Text style={styles.heading}>Keep your recovery code private</Text><Text style={styles.body}>Enter it only in the Keyless recovery setup on your computer. Don’t paste it into a setup-request field or send it in a message.</Text>
   <Text style={styles.heading}>Prepare this phone</Text><Text style={styles.body}>{ready===null?'Checking this phone’s setup…':ready?'This phone has a local key. Your computer must verify it as a replacement key and provide a recovery request before access can move.':'This phone is not prepared yet. This build needs assisted setup on your computer to prepare a replacement phone. Recovery cannot finish from this screen alone.'}</Text>
   {ready?<TouchableOpacity accessibilityRole="button" style={styles.button} onPress={()=>setReview(true)}><Text style={styles.buttonText}>Review a recovery request</Text></TouchableOpacity>:null}
   <Text style={styles.note}>Opening this screen does not change your identity or restore account access.</Text>
 </ScrollView></SafeAreaView>;
}
const styles=StyleSheet.create({page:{flex:1,backgroundColor:'#F7F7FA'},content:{padding:24},back:{minHeight:48,justifyContent:'center'},link:{fontSize:16,color:'#244BC0'},title:{fontSize:32,fontWeight:'700',color:'#111',marginTop:20},body:{fontSize:17,lineHeight:26,color:'#595963',marginTop:12},heading:{fontSize:20,fontWeight:'600',color:'#111',marginTop:28},button:{backgroundColor:'#244BC0',padding:18,borderRadius:16,alignItems:'center',marginTop:28},buttonText:{fontSize:16,fontWeight:'600',color:'#FFF'},note:{fontSize:14,lineHeight:22,color:'#595963',marginTop:22}});
