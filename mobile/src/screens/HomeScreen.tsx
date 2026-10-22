import * as Crypto from 'expo-crypto';
import { toByteArray } from 'base64-js';
import { StatusBar } from 'expo-status-bar';
import { useEffect, useState } from 'react';
import { ActivityIndicator, Alert, SafeAreaView, ScrollView, StyleSheet, Text, TouchableOpacity, View } from 'react-native';
import { AuthSession, getPendingAuthRequests } from '../api/keyless';
import { getKeylessIdentity } from '../crypto/identity';
import PhoneEnrollmentSetupScreen from './PhoneEnrollmentSetupScreen';
import AdditionalPhoneScreen from './AdditionalPhoneScreen';
import RecoverySetupScreen from './RecoverySetupScreen';
import RecoveryReplacementScreen from './RecoveryReplacementScreen';
import HostedTestConnectionScreen from './HostedTestConnectionScreen';
import ComputerTrustSetupScreen from './ComputerTrustSetupScreen';

type Props={onShowWelcome?:()=>void;onVerifyComputerSetup?:()=>void;onReviewPhoneSetup?:()=>void;computerName?:string;computerDeviceId?:string;revokingComputer?:boolean;onConnectComputer:()=>void;onReviewSignIn:(request:AuthSession)=>void;onRevokeComputer:(id:string)=>void};
type Tab='Home'|'Devices'|'Settings';
type Detail='phone'|'additional'|'recovery'|'replace'|'tests'|'trust'|null;
function Row({title,subtitle,onPress}:{title:string;subtitle:string;onPress:()=>void}) {
  return <TouchableOpacity accessibilityRole="button" style={styles.row} onPress={onPress}><View style={styles.grow}><Text style={styles.rowTitle}>{title}</Text><Text style={styles.description}>{subtitle}</Text></View><Text style={styles.chevron}>›</Text></TouchableOpacity>;
}
export default function HomeScreen({computerName,computerDeviceId,revokingComputer=false,onConnectComputer,onReviewSignIn,onRevokeComputer,onShowWelcome}:Props){
  const [tab,setTab]=useState<Tab>('Home'),[detail,setDetail]=useState<Detail>(null);
  const [pending,setPending]=useState<AuthSession|null>(null),[checking,setChecking]=useState(true),[offline,setOffline]=useState(false);
  const [tools,setTools]=useState(false),[deviceDetails,setDeviceDetails]=useState(false);
  const hasComputer=Boolean(computerName&&computerDeviceId);
  useEffect(()=>{
    let active=true,inFlight=false,controller:AbortController|undefined;
    async function poll(){
      if(inFlight)return;inFlight=true;controller=new AbortController();
      const timer=setTimeout(()=>controller?.abort(),8000);
      try{
        const identity=await getKeylessIdentity();
        if(!active)return;
        const requests=await getPendingAuthRequests(identity.credentialId,controller.signal);
        if(active){setPending(requests.find(item=>item.status==='pending'&&item.expiresAt>Date.now())??null);setOffline(false);}
      }catch{if(active){setPending(null);setOffline(true);}}
      finally{clearTimeout(timer);inFlight=false;if(active)setChecking(false);}
    }
    void poll();const interval=setInterval(()=>void poll(),3000);
    return()=>{active=false;controller?.abort();clearInterval(interval);};
  },[]);
  async function phoneDetails(){
    try{const identity=await getKeylessIdentity(),bytes=toByteArray(identity.publicKey);if(bytes.length!==32)throw Error('Invalid key');
      const digest=await Crypto.digest(Crypto.CryptoDigestAlgorithm.SHA256,new Uint8Array(bytes));
      const fingerprint=Array.from(new Uint8Array(digest),b=>b.toString(16).padStart(2,'0')).join('');
      Alert.alert('Phone details','Credential ID:\n'+identity.credentialId+'\n\nPublic-key fingerprint:\n'+fingerprint.match(/.{1,8}/g)!.join(' ')+'\n\nThis is public information. Your private key stays on this phone.');
    }catch{Alert.alert('Details unavailable','Could not read this phone’s public identity.');}
  }
  const close=()=>setDetail(null);
  if(detail==='phone')return <PhoneEnrollmentSetupScreen onClose={close}/>;
  if(detail==='additional')return <AdditionalPhoneScreen onClose={close}/>;
  if(detail==='recovery')return <RecoverySetupScreen onClose={close}/>;
  if(detail==='replace')return <RecoveryReplacementScreen onClose={close}/>;
  if(detail==='tests')return <HostedTestConnectionScreen onClose={close}/>;
  if(detail==='trust')return <ComputerTrustSetupScreen onClose={close}/>;
  return <SafeAreaView style={styles.page}>
    <StatusBar style="dark"/>
    <View style={styles.header}><Text style={styles.brand}>Keyless</Text><Text accessibilityRole="header" style={styles.title}>{tab==='Home'?'Sign-ins':tab}</Text><Text style={styles.subtitle}>{tab==='Home'?'Review requests you started on your computer.':tab==='Devices'?'Your paired computers and phone setup.':'Recovery, phone details, and help.'}</Text></View>
    <ScrollView key={tab} contentContainerStyle={styles.content}>
      {tab==='Home'?<>
        <View style={styles.card} accessibilityLiveRegion="polite">
          <Text style={styles.sectionLabel}>SIGN-IN REQUESTS</Text>
          {checking?<View style={styles.loading}><ActivityIndicator color="#111"/><Text style={styles.description}>Checking for requests…</Text></View>:offline?<><Text style={styles.cardTitle}>Can’t reach your computer</Text><Text style={styles.body}>Open Keyless on your computer and use the same Wi-Fi. We’ll check again automatically.</Text></>:pending?<>
            <Text style={styles.cardTitle}>{pending.appName}</Text><Text style={styles.body}>From {pending.computerName}</Text>{pending.origin?<Text selectable style={styles.origin}>{pending.origin}</Text>:null}
            <TouchableOpacity accessibilityRole="button" style={styles.primary} onPress={()=>onReviewSignIn(pending)}><Text style={styles.primaryText}>Review sign-in</Text></TouchableOpacity>
          </>:<><Text style={styles.cardTitle}>No requests waiting</Text><Text style={styles.body}>Start a sign-in on your computer. Its approval request will appear here.</Text></>}
        </View>
        <Row title="Connect a computer" subtitle="Scan its Keyless pairing code." onPress={onConnectComputer}/>
        <Text style={styles.note}>Only approve a request you started yourself.</Text>
      </>:null}
      {tab==='Devices'?<>
        <Text style={styles.sectionLabel}>COMPUTERS</Text>
        {hasComputer?<View style={styles.card}><View style={styles.deviceHeader}><View style={styles.deviceIcon}><Text style={styles.deviceIconText}>PC</Text></View><View style={styles.grow}><Text style={styles.rowTitle}>{computerName}</Text><Text style={styles.description}>Paired with this phone</Text></View></View>
          <TouchableOpacity accessibilityRole="button" accessibilityState={{expanded:deviceDetails}} style={styles.detailToggle} onPress={()=>setDeviceDetails(!deviceDetails)}><Text style={styles.link}>{deviceDetails?'Hide details':'Connection details'}</Text></TouchableOpacity>
          {deviceDetails?<><Text style={styles.description}>Device ID</Text><Text selectable style={styles.deviceId}>{computerDeviceId}</Text><TouchableOpacity accessibilityRole="button" accessibilityState={{disabled:revokingComputer}} disabled={revokingComputer} style={[styles.remove,revokingComputer&&styles.disabled]} onPress={()=>{if(computerDeviceId)onRevokeComputer(computerDeviceId);}}><Text style={styles.removeText}>{revokingComputer?'Removing access…':'Remove computer access'}</Text></TouchableOpacity></>:null}
        </View>:<View style={styles.card}><Text style={styles.cardTitle}>No paired computers</Text><Text style={styles.body}>Connect a computer to start using Keyless.</Text></View>}
        <Row title="Connect a computer" subtitle="Scan a pairing code." onPress={onConnectComputer}/>
        <Text style={styles.groupTitle}>Phone setup</Text><Row title="Set up this phone" subtitle="Review a setup request from your computer." onPress={()=>setDetail('phone')}/><Row title="Add another phone" subtitle="Approve an additional phone." onPress={()=>setDetail('additional')}/>
      </>:null}
      {tab==='Settings'?<>
        <Text style={styles.sectionLabel}>RECOVERY</Text><Row title="Set up recovery" subtitle="Prepare for losing access to your phone." onPress={()=>setDetail('recovery')}/><Row title="Recover access" subtitle="Use recovery to move access to this phone." onPress={()=>setDetail('replace')}/>
        <Text style={styles.groupTitle}>This app</Text><Row title="Phone details" subtitle="View your public identity and fingerprint." onPress={()=>void phoneDetails()}/>{onShowWelcome?<Row title="Welcome screen" subtitle="Return to the app introduction." onPress={onShowWelcome}/>:null}
        <TouchableOpacity accessibilityRole="button" accessibilityState={{expanded:tools}} style={styles.detailToggle} onPress={()=>setTools(!tools)}><Text style={styles.link}>{tools?'Hide advanced tools':'Advanced tools'}</Text></TouchableOpacity>
        {tools?<><Row title="Computer setup trust" subtitle="Inspect the trusted setup authority." onPress={()=>setDetail('trust')}/><Row title="Hosted test tools" subtitle="Checks for the separate disposable account." onPress={()=>setDetail('tests')}/></>:null}
      </>:null}
    </ScrollView>
    <View style={styles.navigation}>{(['Home','Devices','Settings'] as Tab[]).map(item=><TouchableOpacity key={item} accessibilityRole="tab" accessibilityState={{selected:tab===item}} style={styles.tab} onPress={()=>setTab(item)}><View style={[styles.tabMarker,tab===item&&styles.tabMarkerActive]}/><Text style={[styles.tabText,tab===item&&styles.tabActive]}>{item}</Text></TouchableOpacity>)}</View>
  </SafeAreaView>;
}
const styles=StyleSheet.create({page:{flex:1,backgroundColor:'#F7F7FA'},header:{paddingHorizontal:24,paddingTop:18,paddingBottom:20},brand:{fontSize:18,fontWeight:'700',color:'#111',letterSpacing:-0.5},title:{fontSize:32,fontWeight:'700',color:'#111',letterSpacing:-0.8,marginTop:22},subtitle:{fontSize:15,lineHeight:22,color:'#777780',marginTop:8},content:{paddingHorizontal:24,paddingBottom:28},card:{backgroundColor:'#FFF',borderRadius:20,padding:20,borderWidth:1,borderColor:'#E2E2E7',marginBottom:14},sectionLabel:{fontSize:11,fontWeight:'600',letterSpacing:1,color:'#777780',marginBottom:14},cardTitle:{fontSize:21,fontWeight:'600',color:'#111',marginTop:4},body:{fontSize:16,lineHeight:24,color:'#66666F',marginTop:10},row:{backgroundColor:'#FFF',borderWidth:1,borderColor:'#E2E2E7',borderRadius:16,flexDirection:'row',alignItems:'center',gap:12,padding:18,marginBottom:10,minHeight:76},grow:{flex:1},rowTitle:{fontSize:17,fontWeight:'600',color:'#111'},description:{fontSize:14,lineHeight:21,color:'#777780',marginTop:4},chevron:{fontSize:24,color:'#777780'},loading:{flexDirection:'row',alignItems:'center',gap:12,paddingVertical:12},primary:{backgroundColor:'#111',borderRadius:14,padding:16,alignItems:'center',marginTop:20},primaryText:{color:'#FFF',fontSize:16,fontWeight:'600'},origin:{fontSize:14,color:'#444',marginTop:10},note:{fontSize:13,lineHeight:20,color:'#777780',padding:10},deviceHeader:{flexDirection:'row',alignItems:'center',gap:14},deviceIcon:{width:44,height:44,backgroundColor:'#111',borderRadius:14,alignItems:'center',justifyContent:'center'},deviceIconText:{color:'#FFF',fontWeight:'600'},detailToggle:{minHeight:48,paddingVertical:16},link:{fontSize:15,color:'#44444C'},deviceId:{fontSize:12,color:'#666',marginTop:8},remove:{borderWidth:1,borderColor:'#E6B6B2',borderRadius:12,padding:14,marginTop:18,alignItems:'center'},removeText:{fontSize:14,color:'#B42318',fontWeight:'600'},disabled:{opacity:0.5},groupTitle:{fontSize:18,fontWeight:'600',color:'#111',marginTop:18,marginBottom:14},navigation:{flexDirection:'row',borderTopWidth:1,borderColor:'#DDDDE3',backgroundColor:'#FFF',paddingBottom:6,paddingTop:6},tab:{flex:1,minHeight:54,alignItems:'center',justifyContent:'center',gap:7},tabText:{fontSize:14,color:'#777780'},tabActive:{fontWeight:'700',color:'#111'},tabMarker:{width:22,height:3,borderRadius:3,backgroundColor:'transparent'},tabMarkerActive:{backgroundColor:'#111'}});
