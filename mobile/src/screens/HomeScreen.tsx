import { getRecoveryStatus, RecoveryStatus } from '../crypto/recovery-status';
import { createRequestPoller } from '../api/request-poller';
import KeylessInfoScreen from './KeylessInfoScreen';
import RecoveryEntryScreen from './RecoveryEntryScreen';
import * as Crypto from 'expo-crypto';
import { toByteArray } from 'base64-js';
import { StatusBar } from 'expo-status-bar';
import { useEffect, useRef, useState } from 'react';
import { AppState, ActivityIndicator, Alert, SafeAreaView, ScrollView, StyleSheet, Text, TouchableOpacity, View } from 'react-native';
import { AuthSession, getPendingAuthRequests } from '../api/keyless';
import { getKeylessIdentity } from '../crypto/identity';
import PhoneEnrollmentSetupScreen from './PhoneEnrollmentSetupScreen';
import AdditionalPhoneScreen from './AdditionalPhoneScreen';
import RecoverySetupScreen from './RecoverySetupScreen';
import RecoveryReplacementScreen from './RecoveryReplacementScreen';
import HostedTestConnectionScreen from './HostedTestConnectionScreen';
import IndependentSigninScreen from './IndependentSigninScreen';
import ComputerTrustSetupScreen from './ComputerTrustSetupScreen';

type Props={onShowWelcome?:()=>void;onVerifyComputerSetup?:()=>void;onReviewPhoneSetup?:()=>void;computerName?:string;computerDeviceId?:string;revokingComputer?:boolean;onConnectComputer:()=>void;onReviewSignIn:(request:AuthSession)=>void;onRevokeComputer:(id:string)=>void};
type Tab='Home'|'Accounts'|'Recovery'|'Settings';
function TabIcon({name,selected}:{name:Tab;selected:boolean}) {
  const color=selected?'#20211D':'#666670';
  return <View style={styles.navIcon} accessibilityElementsHidden importantForAccessibility="no-hide-descendants">
    {name==='Home'?<><View style={[styles.houseRoof,{borderColor:color}]}/><View style={[styles.houseBody,{borderColor:color}]}><View style={[styles.houseDoor,{borderColor:color}]}/></View></>:name==='Recovery'?<Text style={{color,fontSize:21}}>✚</Text>:name==='Accounts'?<><View style={[styles.monitor,{borderColor:color}]}/><View style={[styles.monitorStand,{backgroundColor:color}]}/><View style={[styles.monitorFoot,{backgroundColor:color}]}/></>:<>{[0,1,2].map(index=><View key={index} style={[styles.sliderRail,{top:4+index*8,backgroundColor:color}]}><View style={[styles.sliderKnob,{left:index===1?13:5,borderColor:color}]}/></View>)}</>}
  </View>;
}
type Detail='independent'|'phone'|'additional'|'recovery'|'replace'|'tests'|'trust'|'about'|'help'|'identity'|null;
function Row({title,subtitle,onPress}:{title:string;subtitle:string;onPress:()=>void}) {
  return <TouchableOpacity accessibilityRole="button" style={styles.row} onPress={onPress}><View style={styles.grow}><Text style={styles.actionTitle}>{title}</Text><Text style={styles.description}>{subtitle}</Text></View><Text style={styles.chevron}>›</Text></TouchableOpacity>;
}
export default function HomeScreen({computerName,computerDeviceId,revokingComputer=false,onConnectComputer,onReviewSignIn,onRevokeComputer,onShowWelcome}:Props){
  const [tab,setTab]=useState<Tab>('Home'),[detail,setDetail]=useState<Detail>(null);
  const [pending,setPending]=useState<AuthSession|null>(null),[checking,setChecking]=useState(true),[offline,setOffline]=useState(false);
  const [retry,setRetry]=useState(0);
  const [help,setHelp]=useState(false);
  const [tools,setTools]=useState(false),[deviceDetails,setDeviceDetails]=useState(false);
  const hasComputer=Boolean(computerName&&computerDeviceId);
  const [recoveryStatus,setRecoveryStatus]=useState<RecoveryStatus|null>(null);
  useEffect(()=>{
    let alive=true,active=AppState.currentState==='active'||AppState.currentState===null,version=0;
    let controller:AbortController|undefined,deadline:ReturnType<typeof setTimeout>|undefined,expiry:ReturnType<typeof setTimeout>|undefined;
    function clear(){version++;controller?.abort();clearTimeout(deadline);clearTimeout(expiry);}
    async function refresh(){
      if(!alive||!active)return;
      clear();setRecoveryStatus(null);const ticket=version;controller=new AbortController();const signal=controller.signal;
      deadline=setTimeout(()=>{if(alive&&ticket===version){version++;controller?.abort();setRecoveryStatus(null);}},8000);
      try{const value=await getRecoveryStatus(signal);if(alive&&active&&ticket===version){
        setRecoveryStatus(value);expiry=setTimeout(()=>{if(alive)setRecoveryStatus(null);},Math.max(0,value.expiresAt-Date.now()));
      }}catch{if(alive&&ticket===version)setRecoveryStatus(null);}
      finally{if(ticket===version)clearTimeout(deadline);}
    }
    const listener=AppState.addEventListener('change',state=>{active=state==='active';clear();setRecoveryStatus(null);if(active)void refresh();});
    void refresh();const timer=setInterval(()=>void refresh(),30000);
    return()=>{alive=false;clear();clearInterval(timer);listener.remove();};
  },[detail,retry]);
  const recoveryLabel=recoveryStatus?.status==='enabled'?'Code set up · Web Demo on this PC':recoveryStatus?.status==='not-enabled'?'Code not set up · Review setup':recoveryStatus?.status==='revoked'?'Phone revoked · Review recovery':'Status not confirmed · Review setup';

  const connectionColor=checking?'#666670':offline?'#A66B12':'#36644E';
  const connectionText=checking?'Checking request connection':offline?'Request connection unavailable':'Request connection available';
  useEffect(()=>{
    const poller=createRequestPoller<AuthSession[]>({
      load:async signal=>{
        const identity=await getKeylessIdentity();
        if(signal.aborted)throw Error('Request cancelled');
        return getPendingAuthRequests(identity.credentialId,signal);
      },
      onChecking:()=>{setPending(null);setChecking(true);},
      onPause:()=>{setPending(null);setChecking(true);},
      onResult:requests=>{
        setPending(requests.find(item=>item.status==='pending'&&item.expiresAt>Date.now())??null);
        setOffline(false);setChecking(false);
      },
      onError:()=>{setPending(null);setOffline(true);setChecking(false);},
    });
    const subscription=AppState.addEventListener('change',state=>poller.setActive(state==='active'));
    poller.setActive(AppState.currentState==='active'||AppState.currentState===null);
    return()=>{subscription.remove();poller.dispose();};
  },[retry]);
  function phoneDetails(){setDetail('identity');}
  const close=()=>setDetail(null);
  if(detail==='about'||detail==='help'||detail==='identity')return <KeylessInfoScreen kind={detail} onClose={close}/>;
  if(detail==='phone')return <PhoneEnrollmentSetupScreen onClose={close}/>;
  if(detail==='additional')return <AdditionalPhoneScreen onClose={close}/>;
  if(detail==='recovery')return <RecoverySetupScreen onClose={close}/>;
  if(detail==='replace')return <RecoveryEntryScreen onClose={close}/>;
  if(detail==='tests')return <HostedTestConnectionScreen onClose={close}/>;
  if(detail==='independent')return <IndependentSigninScreen onClose={close}/>;
  if(detail==='trust')return <ComputerTrustSetupScreen onClose={close}/>;
  return <SafeAreaView style={styles.page}>
    <StatusBar style="dark"/>
    <ScrollView key={tab} contentContainerStyle={styles.content}>
      <View style={styles.mast}><Text style={styles.brand}>Keyless</Text>
        <TouchableOpacity accessibilityRole="button" accessibilityLabel="Phone details" style={styles.profile} onPress={phoneDetails}><View style={styles.phoneOutline}/></TouchableOpacity>
      </View>
      <Text style={styles.sectionLabel}>{tab === 'Home' ? new Date().toLocaleDateString(undefined,{weekday:'long',month:'long',day:'numeric'}).toUpperCase() : tab === 'Accounts' ? 'YOUR DIGITAL ACCESS' : tab === 'Recovery' ? 'RECOVERY CENTRE' : 'KEYLESS'}</Text>
      <Text accessibilityRole="header" style={styles.title}>{tab === 'Home' ? 'Your Keyless' : tab === 'Recovery' ? 'What if you lost your phone today?' : tab}</Text>
      {tab==='Home'?<>
        <View style={styles.requestPanel} accessibilityLiveRegion="polite">
          <Text style={styles.panelLabel}>{checking?'CHECKING CONNECTION':offline?'CONNECTION UNAVAILABLE':pending?'SIGN-IN WAITING':'SIGN-IN REQUESTS'}</Text>
          <Text style={styles.panelTitle}>{checking?'Checking requests…':offline?'Reconnect your computer':pending?pending.appName:'You’re all caught up.'}</Text>
          <Text style={styles.panelBody}>{offline?'Open Keyless on your computer and use the same Wi-Fi.':pending?pending.computerName:'New requests appear here.'}</Text>
          {pending?.origin && <Text selectable style={styles.panelBody}>{pending.origin}</Text>}
          {pending && !offline && !checking && <TouchableOpacity accessibilityRole="button" style={styles.panelAction} onPress={()=>onReviewSignIn(pending)}><Text style={styles.panelButton}>Review request   →</Text></TouchableOpacity>}
          {offline && !checking && <TouchableOpacity accessibilityRole="button" style={styles.panelAction} onPress={()=>{setChecking(true);setRetry(value=>value+1);}}><Text style={styles.panelButton}>Try again   →</Text></TouchableOpacity>}
        </View>
        <TouchableOpacity accessibilityRole="button" style={styles.paper} onPress={()=>setTab('Recovery')}>
          <Text style={styles.sectionLabel}>YOUR RECOVERY</Text><Text style={styles.cardTitle}>{recoveryLabel.split(' · ')[0]}</Text>
          <Text style={styles.link}>Review recovery options   ›</Text>
        </TouchableOpacity>
        <Text accessibilityRole="header" style={styles.cardTitle}>At a glance</Text>
        <Row title={hasComputer ? computerName! : 'Connect your first computer'} subtitle={hasComputer?'Paired computer':'Scan its pairing code to get started.'} onPress={hasComputer?()=>setTab('Accounts'):onConnectComputer}/>
        <Row title="This phone" subtitle="View verification code" onPress={phoneDetails}/>
      </>:null}
      {tab==='Recovery'?<>
        <Text style={styles.subtitle}>Manage the recovery code for your paired computer.</Text>
        <View style={styles.paper}><Text style={styles.sectionLabel}>RECOVERY STATUS</Text><Text style={styles.cardTitle}>{recoveryLabel}</Text></View>
        <Text style={styles.cardTitle}>Your recovery options</Text>
        <Row title="Set up recovery" subtitle="Review setup with your trusted phone." onPress={()=>setDetail('recovery')}/>
        <Row title="Recover access on a new phone" subtitle="Use your saved code and computer." onPress={()=>setDetail('replace')}/>
      </>:null}
      {tab==='Accounts'?<>
        <Text style={styles.subtitle}>Manage the devices you use to access your accounts.</Text><Text style={styles.sectionLabel}>THIS PHONE</Text><View style={styles.card}><View style={styles.deviceHeader}><View style={styles.deviceGlyph} accessibilityElementsHidden importantForAccessibility="no-hide-descendants"><View style={styles.phoneOutline}><View style={styles.phoneSpeaker}/><View style={styles.phoneHomeBar}/></View></View><View style={styles.grow}><Text style={styles.rowTitle}>This phone</Text><Text style={styles.description}>Your local Keyless identity</Text></View></View><TouchableOpacity accessibilityRole="button" style={styles.detailToggle} onPress={()=>void phoneDetails()}><View style={styles.disclosureHeading}><Text style={styles.link}>View verification code</Text><Text style={styles.chevron}>›</Text></View></TouchableOpacity></View>
        <Text style={styles.sectionLabel}>COMPUTERS</Text>
        {hasComputer?<View style={styles.card}><View style={styles.deviceHeader}><View style={styles.deviceGlyph}><TabIcon name="Accounts" selected={true}/></View><View style={styles.grow}><Text style={styles.rowTitle}>{computerName}</Text><Text style={styles.description}>Paired with this phone</Text><View style={[styles.connectionHeading,{marginTop:8,flexWrap:'wrap'}]}><View style={[styles.signalDot,{backgroundColor:connectionColor}]}/><Text style={styles.description}>{connectionText}</Text></View></View></View>
          <TouchableOpacity accessibilityRole="button" accessibilityState={{expanded:deviceDetails}} style={styles.detailToggle} onPress={()=>setDeviceDetails(!deviceDetails)}><View style={styles.disclosureHeading}><Text style={styles.link}>{deviceDetails?'Hide details':'Connection details'}</Text><View style={[styles.disclosureChevron,deviceDetails&&styles.disclosureOpen]}/></View></TouchableOpacity>
          {deviceDetails?<><Text style={styles.description}>This checks the request server, not this computer’s online status.</Text><Text style={styles.description}>Device ID</Text><Text selectable style={styles.deviceId}>{computerDeviceId}</Text><TouchableOpacity accessibilityRole="button" accessibilityState={{disabled:revokingComputer}} disabled={revokingComputer} style={[styles.remove,revokingComputer&&styles.disabled]} onPress={()=>{if(computerDeviceId)onRevokeComputer(computerDeviceId);}}><Text style={styles.removeText}>{revokingComputer?'Removing access…':'Remove computer access'}</Text></TouchableOpacity></>:null}
        </View>:<View style={styles.card}><Text style={styles.cardTitle}>No paired computers</Text><Text style={styles.body}>Connect a computer to start using Keyless.</Text></View>}
        <Row title="Connect a computer" subtitle="Scan a pairing code." onPress={onConnectComputer}/>
        <Text accessibilityRole="header" style={styles.groupTitle}>PHONE SETUP</Text><Row title="Add another phone" subtitle="Approve an additional phone." onPress={()=>setDetail('additional')}/>
      </>:null}
      {tab==='Settings'?<>
        <Text style={styles.sectionLabel}>PREFERENCES</Text><Row title="Recovery preferences" subtitle="Prepare for losing access to your phone." onPress={()=>setDetail('recovery')}/><Row title="Recover access" subtitle="Use recovery to move access to this phone." onPress={()=>setDetail('replace')}/>
        <Text accessibilityRole="header" style={styles.groupTitle}>ABOUT & HELP</Text><Row title="Phone details" subtitle="View your public-key verification code." onPress={()=>void phoneDetails()}/><Row title="About Keyless" subtitle="How Keyless works." onPress={()=>setDetail('about')}/>
        <Row title="Help with sign-ins" subtitle="Connection, approvals, and recovery." onPress={()=>setDetail('help')}/>
        <Text style={styles.note}>Keyless · Version 1.0.0</Text>
        <Row title="Independent sign-in test" subtitle="Scan a QR for the separate demonstration website." onPress={()=>setDetail('independent')}/>
        {__DEV__ ? <><TouchableOpacity accessibilityRole="button" accessibilityState={{expanded:tools}} style={styles.advancedCard} onPress={()=>setTools(!tools)}><View style={styles.disclosureHeading}><Text style={styles.rowTitle}>Advanced tools</Text><View style={[styles.disclosureChevron,tools&&styles.disclosureOpen]}/></View><Text style={styles.description}>{tools?'Tap to hide setup and test tools.':'Setup trust and hosted tests · Tap to expand'}</Text></TouchableOpacity>
        {tools?<><Row title="Computer setup trust" subtitle="Inspect the trusted setup authority." onPress={()=>setDetail('trust')}/><Row title="Hosted test tools" subtitle="Checks for the separate disposable account." onPress={()=>setDetail('tests')}/></>:null}</> : null}
      </>:null}
    </ScrollView>
    <View style={styles.navigation}>{(['Home','Accounts','Recovery','Settings'] as Tab[]).map(item=><TouchableOpacity key={item} accessibilityRole="tab" accessibilityState={{selected:tab===item}} style={styles.tab} onPress={()=>setTab(item)}><TabIcon name={item} selected={tab===item}/><Text style={[styles.tabText,tab===item&&styles.tabActive]}>{item}</Text></TouchableOpacity>)}</View>
  </SafeAreaView>;
}
const styles=StyleSheet.create({
 mast:{flexDirection:'row',alignItems:'center',justifyContent:'space-between',paddingTop:8},
 profile:{width:48,height:48,alignItems:'center',justifyContent:'center'},
 requestPanel:{marginTop:22,backgroundColor:'#2C2D28',padding:22,borderRadius:20},
 panelLabel:{fontSize:11,letterSpacing:1.1,color:'#E3D9B8',fontWeight:'600'},
 panelTitle:{fontSize:26,fontWeight:'600',letterSpacing:-0.7,color:'#FAFAF5',marginTop:16},
 panelBody:{fontSize:15,lineHeight:22,color:'#D4D5CA',marginTop:6},
 panelAction:{minHeight:48,justifyContent:'center',marginTop:14,borderTopWidth:1,borderColor:'#57584F'},
 panelButton:{color:'#FAFAF5',fontWeight:'600',fontSize:16},
 paper:{backgroundColor:'#FCFCF7',borderWidth:1,borderColor:'#DADBD1',borderRadius:18,paddingHorizontal:20,paddingBottom:20,marginVertical:16},

 actionTitle:{fontSize:19,fontWeight:'600',color:'#20211D',flexShrink:1},
 deviceGlyph:{width:32,height:38,alignItems:'center',justifyContent:'center'},
 phoneOutline:{width:21,height:33,borderWidth:1.8,borderColor:'#585A50',borderRadius:5,alignItems:'center'},
 phoneSpeaker:{width:7,height:2,borderRadius:1,backgroundColor:'#585A50',marginTop:3},
 phoneHomeBar:{position:'absolute',bottom:3,width:8,height:2,borderRadius:1,backgroundColor:'#585A50'},

 homeContent:{flexGrow:1},
 homeMain:{paddingTop:48,paddingBottom:48},
 statusLine:{flexDirection:'row',alignItems:'center',gap:9,minHeight:24},
 statusLabel:{fontSize:10,fontWeight:'600',letterSpacing:1.3,color:'#585A50',flexShrink:1},
 homeTitle:{fontSize:38,fontWeight:'700',letterSpacing:-1.2,color:'#20211D',marginTop:24},
 homeDescription:{fontSize:17,lineHeight:26,color:'#585A50',marginTop:16,maxWidth:360},
 retryAction:{alignSelf:'flex-start',minHeight:48,flexDirection:'row',alignItems:'center',gap:20,paddingVertical:12,paddingHorizontal:20,borderRadius:24,backgroundColor:'#E9E9EE',marginTop:24},
 retryText:{fontSize:16,fontWeight:'600',color:'#20211D'},
 requestSummary:{borderTopWidth:1,borderColor:'#DADBD2',paddingTop:24,marginTop:28},
 homeUtilities:{marginTop:'auto',paddingTop:24},
 utilityRow:{borderTopWidth:1,borderColor:'#DADBD2',paddingVertical:22,minHeight:80,flexDirection:'row',alignItems:'center',gap:16},
rowIcon:{width:36,height:40,alignItems:"center",justifyContent:"center"},recoveryCard:{backgroundColor:'#FFF9ED',borderColor:'#DDCA9F',borderWidth:1,borderRadius:20,padding:20,marginTop:8},recoveryButton:{minHeight:48,padding:14,borderRadius:12,backgroundColor:'#FFF',borderWidth:1,borderColor:'#BCA472',alignItems:'center',marginTop:16},recoveryButtonText:{color:'#614400',fontSize:16,fontWeight:'600'},
 navIcon:{width:28,height:27,alignItems:'center'},houseRoof:{position:'absolute',width:16,height:16,borderTopWidth:2,borderLeftWidth:2,transform:[{rotate:'45deg'}],top:3},houseBody:{position:'absolute',bottom:1,width:19,height:15,borderWidth:2,borderTopWidth:0,borderRadius:2,backgroundColor:'#FFF',alignItems:'center',justifyContent:'flex-end'},houseDoor:{width:6,height:9,borderWidth:1.5,borderBottomWidth:0},monitor:{position:'absolute',top:2,width:25,height:17,borderWidth:2,borderRadius:3},monitorStand:{position:'absolute',top:19,width:2,height:5},monitorFoot:{position:'absolute',bottom:1,width:12,height:2,borderRadius:2},sliderRail:{position:'absolute',left:2,width:24,height:2},sliderKnob:{position:'absolute',top:-3,width:7,height:8,borderWidth:1.5,borderRadius:2,backgroundColor:'#FFF'},connectionCard:{padding:18,borderRadius:18,borderWidth:1,borderColor:'#DEDFD5',backgroundColor:'#FFF',marginBottom:24},connectionHeading:{flexDirection:'row',alignItems:'center',gap:10,flexWrap:'wrap'},signalDot:{width:9,height:9,borderRadius:5},advancedCard:{paddingVertical:20,borderTopWidth:1,borderColor:'#DADBD2',marginTop:24,marginBottom:12},disclosureHeading:{flexDirection:'row',alignItems:'center',justifyContent:'space-between',gap:12},disclosureChevron:{width:9,height:9,borderRightWidth:1.8,borderBottomWidth:1.8,borderColor:'#616358',transform:[{rotate:'45deg'}],marginRight:4,marginBottom:4},disclosureOpen:{transform:[{rotate:'225deg'}],marginBottom:-4},
page:{flex:1,backgroundColor:'#F6F6F0'},header:{paddingHorizontal:28,paddingTop:24,paddingBottom:12},brand:{fontSize:24,fontWeight:'700',color:'#20211D',letterSpacing:-0.5},title:{fontSize:32,fontWeight:'700',color:'#20211D',letterSpacing:-1.1,marginTop:6},subtitle:{fontSize:15,lineHeight:22,color:'#585A50',marginTop:8},content:{paddingHorizontal:28,paddingBottom:20},card:{paddingVertical:22,borderBottomWidth:1,borderColor:'#DADBD2',marginBottom:20},sectionLabel:{fontSize:12,fontWeight:'600',letterSpacing:1.3,color:'#585A50',marginTop:20,marginBottom:4},cardTitle:{fontSize:21,fontWeight:'600',color:'#20211D',marginTop:4},body:{fontSize:16,lineHeight:24,color:'#616358',marginTop:10},row:{borderBottomWidth:1,borderColor:'#DADBD2',flexDirection:'row',alignItems:'center',gap:16,paddingVertical:20,minHeight:80},grow:{flex:1},rowTitle:{flexShrink:1,fontSize:17,fontWeight:'600',color:'#20211D'},description:{fontSize:14,lineHeight:21,color:'#585A50',marginTop:4},chevron:{fontSize:24,color:'#585A50'},loading:{flexDirection:'row',alignItems:'center',gap:12,paddingVertical:12},primary:{backgroundColor:'#20211D',borderRadius:14,padding:16,alignItems:'center',marginTop:20},primaryText:{color:'#FFF',fontSize:16,fontWeight:'600'},origin:{fontSize:14,color:'#444',marginTop:10},note:{fontSize:13,lineHeight:20,color:'#585A50',padding:10},deviceHeader:{flexDirection:'row',alignItems:'center',gap:14},deviceIcon:{width:44,height:44,backgroundColor:'#20211D',borderRadius:14,alignItems:'center',justifyContent:'center'},deviceIconText:{color:'#FFF',fontWeight:'600'},detailToggle:{minHeight:52,paddingVertical:16,marginTop:8},link:{fontSize:17,fontWeight:'600',color:'#20211D',flexShrink:1},deviceId:{fontSize:12,color:'#666',marginTop:8},remove:{borderWidth:1,borderColor:'#E6B6B2',borderRadius:12,padding:14,marginTop:18,alignItems:'center'},removeText:{fontSize:14,color:'#B42318',fontWeight:'600'},disabled:{opacity:0.5},groupTitle:{fontSize:12,fontWeight:'600',letterSpacing:1.3,color:'#585A50',marginTop:32,marginBottom:8},navigation:{flexDirection:'row',borderTopWidth:1,borderColor:'#DADBD2',backgroundColor:'#FFF',paddingBottom:6,paddingTop:6},tab:{flex:1,minHeight:55,alignItems:'center',justifyContent:'center',gap:7},tabText:{fontSize:12,color:'#585A50'},tabActive:{fontWeight:'700',color:'#20211D'},tabMarker:{width:22,height:3,borderRadius:3,backgroundColor:'transparent'},tabMarkerActive:{backgroundColor:'#20211D'}});
