import { useRef, useState } from 'react';
import { ActivityIndicator, StyleSheet, Text, TouchableOpacity, View } from 'react-native';
import { CameraView, useCameraPermissions } from 'expo-camera';
import { isEnrollmentQr } from '../crypto/enrollment-qr';

export default function EnrollmentScannerScreen({onScanned,onCancel,isAccepted=isEnrollmentQr}:{onScanned:(data:string)=>void;onCancel:()=>void;isAccepted?:(data:string)=>boolean}) {
  const [permission,requestPermission]=useCameraPermissions();
  const accepted=useRef(false);
  const [message,setMessage]=useState('Scan the phone setup QR shown by your local Keyless setup terminal.');
  if(!permission)return <View style={styles.center}><ActivityIndicator/></View>;
  if(!permission.granted)return <View style={styles.permission}>
    <Text style={styles.title}>Allow the camera</Text><Text style={styles.body}>Keyless uses your camera to scan the computer’s phone setup request.</Text>
    <TouchableOpacity style={styles.button} onPress={requestPermission} accessibilityRole="button"><Text style={styles.white}>Allow camera</Text></TouchableOpacity>
    <TouchableOpacity style={styles.button} onPress={onCancel} accessibilityRole="button"><Text style={styles.white}>Cancel</Text></TouchableOpacity>
  </View>;
  return <View style={styles.page}>
    <CameraView style={StyleSheet.absoluteFill} facing="back" barcodeScannerSettings={{barcodeTypes:['qr']}}
      onBarcodeScanned={result=>{
        if(accepted.current)return;
        if(!isAccepted(result.data)){setMessage('This is not a phone setup request. Scan the QR for this setup on your computer.');return;}
        accepted.current=true;
        onScanned(result.data); // Shape recognition is not trust; controller verifies the signed request.
      }}/>
    <View style={styles.top}><TouchableOpacity onPress={()=>{accepted.current=true;onCancel();}} accessibilityRole="button"><Text style={styles.white}>Cancel</Text></TouchableOpacity>
      <Text style={styles.titleLight}>Scan phone setup</Text></View>
    <View style={styles.frame} pointerEvents="none"/>
    <View style={styles.bottom}><Text style={styles.white} accessibilityLiveRegion="polite">{message}</Text></View>
  </View>;
}
const styles=StyleSheet.create({page:{flex:1,backgroundColor:'#111111',alignItems:'center',justifyContent:'center'},center:{flex:1,alignItems:'center',justifyContent:'center'},
 permission:{flex:1,padding:28,paddingTop:80,backgroundColor:'#F7F7FA'},title:{fontSize:30,fontWeight:'700'},body:{fontSize:17,marginTop:20,lineHeight:25},
 button:{padding:18,backgroundColor:'#111111',borderRadius:18,marginTop:20,alignItems:'center'},white:{color:'#FFFFFF',fontSize:17,lineHeight:25},
 top:{position:'absolute',top:64,left:28,right:28},titleLight:{color:'#FFFFFF',fontSize:30,fontWeight:'700',marginTop:24},
 frame:{width:'80%',aspectRatio:1,borderWidth:3,borderColor:'#FFFFFF',borderRadius:20},bottom:{position:'absolute',bottom:48,left:20,right:20,padding:20,backgroundColor:'#111111',borderRadius:18}});
