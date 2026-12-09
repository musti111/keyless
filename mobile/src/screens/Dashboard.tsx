import KeylessIcon from './KeylessIcon';
import { useEffect, useState } from 'react';
import { Alert, SafeAreaView, ScrollView, StyleSheet, Text, TextInput, TouchableOpacity, View } from 'react-native';
import { StatusBar } from 'expo-status-bar';
import AsyncStorage from '@react-native-async-storage/async-storage';
import { AuthSession } from '../api/keyless';
import { RecoveryStatus } from '../crypto/recovery-status';

export type DashboardTab = 'Home' | 'Accounts' | 'Recovery' | 'Settings';
export type Destination = 'identity'|'about'|'help'|'independent'|'recovery'|'replace'|'devices'|'trust'|'tests';
export type Activity = { id:string; title:string; computer:string; time:number };
type Props = { tab:DashboardTab; setTab:(tab:DashboardTab)=>void; open:(d:Destination)=>void; connect:()=>void; retry:()=>void; review:(r:AuthSession)=>void; request:AuthSession|null; checking:boolean; offline:boolean; recovery:RecoveryStatus|null; site:string|null; devices:number; events:Activity[] };
const tabs: DashboardTab[]=['Home','Accounts','Recovery','Settings'];

const palettes = {
 light:{bg:'#F7F7F2',paper:'#FCFCF8',tile:'#ECEDE6',ink:'#1B1C18',muted:'#595E53',line:'#DADDD2',mint:'#E3EDE5',green:'#385F4D'},
 dark:{bg:'#151612',paper:'#20221D',tile:'#2B2E27',ink:'#F6F6EF',muted:'#BCC0B4',line:'#41453B',mint:'#293E32',green:'#AAD2B6'}
};
export default function Dashboard(p:Props){
 const [mode,setMode]=useState<'light'|'dark'>('light'),[name,setName]=useState(''),[draft,setDraft]=useState(''),[edit,setEdit]=useState(false);
 const [query,setQuery]=useState(''),[filter,setFilter]=useState('All'),[practice,setPractice]=useState(0),[allEvents,setAllEvents]=useState(false);
 useEffect(()=>{let live=true; AsyncStorage.multiGet(['keyless.ui.appearance','keyless.ui.displayName']).then((items)=>{if(live){setMode(items[0][1]==='dark'?'dark':'light');setName(items[1][1]||'');}}).catch(()=>{});return()=>{live=false;};},[]);
 const t=palettes[mode], ready=p.recovery?.status==='enabled', known=p.recovery!==null;
 const state=ready?'Ready':known?'Needs attention':'Unconfirmed';
 const site=p.recovery?.origin||p.site;
 const accountName=site?.replace(/^https?:\/\//,'');
 const count=site?1:0;
 const hour=new Date().getHours(),greet=hour<12?'Good morning':hour<18?'Good afternoon':'Good evening';
 const title=p.tab==='Home'?greet+(name?',\n'+name.split(/\s+/)[0]+'.':'.'):p.tab==='Recovery'?'What if you lost\nyour phone today?':p.tab;
 const showAccount=site && accountName?.toLowerCase().includes(query.trim().toLowerCase()) && (filter==='All'||(filter==='Ready to recover'?ready:!ready));
 const initials=name.split(/\s+/).filter(Boolean).map(x=>x[0]).slice(0,2).join('').toUpperCase()||'ID';
 const text=(v:string,style:object={})=><Text style={[{color:t.ink},style]}>{v}</Text>;
 const sub=(v:string)=>text(v,{fontSize:14,lineHeight:20,color:t.muted});
 const section=(v:string)=><Text accessibilityRole="header" style={[s.section,{color:t.ink}]}>{v}</Text>;
 const kicker=(v:string)=>text(v,{fontSize:10,fontWeight:'600',letterSpacing:1.4,color:t.muted});
 const box=[s.box,{borderColor:t.line,backgroundColor:t.paper}];
 const go=(next:DashboardTab)=>{setEdit(false);setPractice(0);p.setTab(next);};
 const row=(glyph:string,label:string,detail:string,tap:()=>void,key=label)=><TouchableOpacity key={key} accessibilityRole="button" onPress={tap} style={[s.row,{borderBottomColor:t.line}]}>
   <View style={[s.glyph,{backgroundColor:t.mint}]}>{text(glyph,{color:t.green,fontSize:17})}</View><View style={s.grow}>{text(label,s.bold)}{detail?sub(detail):null}</View>{text('›',{color:t.muted,fontSize:21})}</TouchableOpacity>;
 const chip=(label:string,selected:boolean,tap:()=>void)=><TouchableOpacity key={label} accessibilityRole="button" accessibilityState={{selected}} style={[s.chip,{backgroundColor:selected?t.ink:t.paper,borderColor:t.line}]} onPress={tap}>{text(label,{color:selected?t.bg:t.ink,fontSize:13,fontWeight:'600'})}</TouchableOpacity>;
 const progress=(on:boolean)=><View style={s.bars}>{[0,1,2].map(n=><View key={n} style={[s.bar,{backgroundColor:on?t.green:t.line}]}/>)}</View>;
 const tile=(icon:string,value:number,label:string,tap:()=>void)=><TouchableOpacity accessibilityRole="button" style={[s.tile,{backgroundColor:t.tile}]} onPress={tap}>{text(icon,{fontSize:20})}{text(String(value),s.value)}{sub(label+'   ›')}</TouchableOpacity>;
 const accountDetails=()=>Alert.alert(accountName||'Account',site+'\nRecovery status: '+state,[{text:'Close'},{text:'View recovery',onPress:()=>go('Recovery')}]);
 return <SafeAreaView style={{flex:1,backgroundColor:t.bg}}><StatusBar style={mode==='dark'?'light':'dark'}/>
 <ScrollView key={p.tab} keyboardShouldPersistTaps="handled" contentContainerStyle={s.content}>
 <View style={s.between}><KeylessIcon name="Brand" color={t.ink} size={28}/><TouchableOpacity accessibilityRole="button" accessibilityLabel="View current sign-in requests" style={[s.glyph,{backgroundColor:t.tile}]} onPress={()=>{if(p.request&&!p.offline&&!p.checking)p.review(p.request);else Alert.alert('Sign-in requests',p.offline?'Request connection unavailable.':p.checking?'Checking for requests.':'No requests waiting.');}}><KeylessIcon name="Bell" color={t.ink} size={22}/></TouchableOpacity></View>
 {kicker(p.tab==='Home'?new Date().toLocaleDateString(undefined,{weekday:'long',day:'numeric',month:'long'}).toUpperCase():p.tab==='Accounts'?'YOUR DIGITAL ACCESS':p.tab==='Recovery'?'RECOVERY CENTRE':'KEYLESS')}
 <View style={s.titleRow}><Text accessibilityRole="header" style={[s.title,{color:t.ink}]}>{title}</Text>{p.tab==='Home'&&<TouchableOpacity accessibilityRole="button" accessibilityLabel="Open profile" onPress={()=>go('Settings')} style={s.avatar}>{text(initials,{color:'white',fontWeight:'700'})}</TouchableOpacity>}</View>
 {p.tab==='Home'&&<>
 <View style={s.darkCard}>{text(p.checking?'Checking connection':p.offline?'Connection unavailable':p.request?'●  Sign-in waiting':'Sign-in requests',{color:'#E4E6D9',fontSize:13})}
 {text(p.request?.appName||(p.offline?'Reconnect your computer':p.checking?'Checking…':'You’re all caught up.'),s.darkTitle)}
 {text(p.request?.computerName||(p.offline?'Open Keyless on your computer.':'New requests appear here.'),s.darkSub)}
 {p.request&&!p.offline&&!p.checking&&<TouchableOpacity accessibilityRole="button" style={s.hit} onPress={()=>p.review(p.request!)}>{text('Review request   →',s.darkSub)}</TouchableOpacity>}
 {p.offline&&<TouchableOpacity onPress={p.retry} style={s.hit}>{text('Try again   →',s.darkSub)}</TouchableOpacity>}</View>
 <TouchableOpacity accessibilityRole="button" style={[box,s.inset]} onPress={()=>go('Recovery')}>{kicker('YOUR KEYLESS')}{text(ready?'You’re ready to recover':'Review your recovery plan',s.lead)}{sub(ready?'A recovery code is set up for the demo account.':'Check the recovery options for this phone.')}{text('Recovery readiness   ·   '+state,s.small)}{progress(ready)}</TouchableOpacity>
 {section('At a glance')}<View style={s.horizontal}>{tile('⊞',count,'Connected accounts',()=>go('Accounts'))}{tile('▣',p.devices,'Paired computers',()=>p.open('devices'))}</View>
 {section('Recent activity')}<View style={box}>{p.events.length?(allEvents?p.events:p.events.slice(0,3)).map(e=>row('✓',e.title,e.computer+' · '+new Date(e.time).toLocaleTimeString(),()=>Alert.alert(e.title,e.computer+'\n'+new Date(e.time).toLocaleString()),e.id)):<View style={s.inset}>{sub('Sign-ins you approve or deny during this app session appear here.')}</View>}</View>
 {p.events.length>3&&chip(allEvents?'Show less':'See all',false,()=>setAllEvents(!allEvents))}
 </>}
 {p.tab==='Accounts'&&<>{sub('Manage where you use Keyless and how you can get back in.')}
 <TextInput accessibilityLabel="Search accounts" placeholder="Search accounts" placeholderTextColor={t.muted} value={query} onChangeText={setQuery} autoCapitalize="none" style={[s.search,{backgroundColor:t.tile,color:t.ink}]}/>
 <View style={s.wrap}>{['All','Ready to recover','Needs attention'].map(f=>chip(f==='All'?'All '+count:f,f===filter,()=>setFilter(f)))}</View>
 {showAccount?row('◈',accountName!,state,accountDetails):<View style={s.inset}>{sub(site?'No matching accounts.':'Your connected website appears here after computer trust is configured.')}</View>}
 <View style={box}>{row('+','Connect a computer','Open the pairing scanner',p.connect)}{row('▣','Manage devices','Phone details and paired computers',()=>p.open('devices'))}</View></>}
 {p.tab==='Recovery'&&<>{sub('See how you can get back into your connected account.')}<View style={s.darkCard}>{text(state.toUpperCase(),s.darkSub)}{text(ready?'Your backup plan is ready':'Review your backup plan',s.darkTitle)}{text(p.recovery?.origin||'Recovery status has not been confirmed.',s.darkSub)}</View>
 {section('Your recovery options')}<View style={box}>{row('▣','Trusted devices',p.devices+' paired computers',()=>p.open('devices'))}{row('⚿','Emergency backup',state,()=>p.open('recovery'))}</View>
 <TouchableOpacity accessibilityRole="button" style={[box,s.inset,{backgroundColor:t.mint}]} onPress={()=>setPractice((practice+1)%4)}>{text(['See how recovery works','1. Find your saved recovery code','2. Start recovery on your computer','3. Review the request on your new phone'][practice],s.bold)}{sub(['Walk through the steps without changing your account.','Keep your recovery code private.','Use the computer where you set up recovery.','Check the details before you confirm.'][practice])}{text(['Start practice   →','Continue   →','Continue   →','Finish practice   ✓'][practice],s.small)}</TouchableOpacity>
 {section('Account coverage')}<View style={[box,s.inset]}>{text((ready?'1':'0')+' of '+count+' with confirmed recovery',s.bold)}{progress(ready)}</View>
 {row('→','Recover access on a new phone','Use your computer and saved recovery code',()=>p.open('replace'))}</>}
 {p.tab==='Settings'&&<><View style={box}>{row(initials,name||'Your profile','Personal information',()=>{setDraft(name);setEdit(true);})}</View>
 {edit&&<View style={[box,s.inset]}>{text('Name on this phone',s.bold)}<TextInput accessibilityLabel="Display name" value={draft} onChangeText={setDraft} maxLength={48} style={[s.search,{backgroundColor:t.tile,color:t.ink}]}/><View style={s.wrap}>{chip('Save',true,async()=>{try{await AsyncStorage.setItem('keyless.ui.displayName',draft.trim());setName(draft.trim());setEdit(false);}catch{Alert.alert('Could not save name');}})}{chip('Cancel',false,()=>setEdit(false))}</View></View>}
 {section('Preferences')}<View style={box}>{row('◎','Phone identity','View verification code',()=>p.open('identity'))}{row('⌾','Biometric approval','How approval works',()=>p.open('about'))}{row('◌','Sign-in notifications','Check requests in Keyless',()=>p.open('help'))}{row('◈','Recovery preferences','Manage your backup plan',()=>go('Recovery'))}</View>
 {section('Dashboard appearance')}<View style={s.horizontal}>{(['light','dark'] as const).map(m=>chip(m==='light'?'☼   Light':'☾   Dark',mode===m,async()=>{try{await AsyncStorage.setItem('keyless.ui.appearance',m);setMode(m);}catch{Alert.alert('Could not save appearance');}}))}</View>
 {section('Support')}<View style={box}>{row('?','Help and support','Connection, approvals and recovery',()=>p.open('help'))}{row('◎','About Keyless','Privacy and phone keys',()=>p.open('about'))}{row('▦','Independent sign-in test','Open the demonstration scanner',()=>p.open('independent'))}{__DEV__&&row('▣','Computer setup trust','Review setup authority',()=>p.open('trust'))}{__DEV__&&row('↗','Hosted test tools','Test the hosted connection',()=>p.open('tests'))}</View></>}
 </ScrollView><View style={[s.nav,{borderColor:t.line}]}>{tabs.map((tab)=><TouchableOpacity key={tab} accessibilityRole="tab" accessibilityState={{selected:p.tab===tab}} style={s.tab} onPress={()=>go(tab)}><KeylessIcon name={tab} size={21} color={p.tab===tab?t.ink:t.muted}/>{text(tab,{fontSize:12,color:p.tab===tab?t.ink:t.muted,fontWeight:p.tab===tab?'700':'400'})}</TouchableOpacity>)}</View></SafeAreaView>;
}
const s=StyleSheet.create({
 content:{paddingHorizontal:20,paddingBottom:32,gap:10},between:{minHeight:62,marginBottom:10,flexDirection:'row',alignItems:'center',justifyContent:'space-between'},titleRow:{flexDirection:'row',alignItems:'center',gap:12,justifyContent:'space-between'},title:{fontSize:32,lineHeight:36,fontWeight:'600',letterSpacing:-1.3,flexShrink:1},avatar:{width:44,height:44,borderRadius:22,backgroundColor:'#23251F',alignItems:'center',justifyContent:'center'},section:{fontSize:19,fontWeight:'600',marginTop:14},darkCard:{backgroundColor:'#20221D',borderRadius:19,padding:20,gap:8,marginTop:6},darkTitle:{color:'#FFF',fontSize:23,fontWeight:'600'},darkSub:{color:'#D9DCD1',fontSize:14,lineHeight:20},lead:{fontSize:20,fontWeight:'600'},box:{borderWidth:1,borderRadius:17,overflow:'hidden'},inset:{padding:17,gap:9},row:{padding:13,flexDirection:'row',alignItems:'center',gap:11,minHeight:62,borderBottomWidth:StyleSheet.hairlineWidth},glyph:{height:36,width:36,borderRadius:12,alignItems:'center',justifyContent:'center'},grow:{flex:1},bold:{fontSize:16,fontWeight:'600'},small:{fontSize:14,fontWeight:'600',marginTop:5},bars:{flexDirection:'row',gap:4},bar:{flex:1,height:4,borderRadius:2},horizontal:{flexDirection:'row',gap:9},tile:{flex:1,padding:16,minHeight:116,borderRadius:16,justifyContent:'space-between'},value:{fontSize:28,fontWeight:'600'},wrap:{flexDirection:'row',flexWrap:'wrap',gap:6},search:{padding:13,minHeight:46,borderRadius:12,fontSize:16,marginTop:5},chip:{paddingHorizontal:13,minHeight:44,borderWidth:1,borderRadius:15,justifyContent:'center'},nav:{flexDirection:'row',borderTopWidth:StyleSheet.hairlineWidth},tab:{flex:1,minHeight:58,alignItems:'center',justifyContent:'center',gap:2},hit:{minHeight:44,justifyContent:'center'}
});
