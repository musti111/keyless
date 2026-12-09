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
 const editProfile=()=>{setDraft(name);setEdit(true);};
 const title=p.tab==='Home'?greet+(name?',\n'+name.split(/\s+/)[0]+'.':'.'):p.tab==='Recovery'?'What if you lost\nyour phone today?':p.tab;
 const [examples,setExamples]=useState(false);
 const sampleAccounts=[
   {name:'Google',handle:'mustafa@gmail.com',badge:'Ready to recover',color:'#4385F5',mark:'G'},
   {name:'Instagram',handle:'@mustafa.k',badge:'Access protected',color:'#CC43EB',mark:'◎'},
   {name:'Discord',handle:'mustafa_92',badge:'Extra check required',color:'#5966ED',mark:'◖'},
   {name:'Google',handle:'studio@keyless.co',badge:'Access protected',color:'#4385F5',mark:'G'},
 ];
 const preview=examples&&!site;
 const accounts=site&&accountName?[{name:accountName,handle:site,badge:ready?'Ready to recover':state,color:'#4385F5',mark:accountName.charAt(0).toUpperCase()}]:preview?sampleAccounts:[];
 const visibleAccounts=accounts.filter(account=>{
   const matches=(account.name+' '+account.handle).toLowerCase().includes(query.trim().toLowerCase());
   return matches&&(filter==='All'||(filter==='Ready to recover'?account.badge==='Ready to recover':!['Ready to recover','Access protected'].includes(account.badge)));
 });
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
 const tile=(icon:'Accounts'|'Phone',value:number,label:string,tap:()=>void)=><TouchableOpacity accessibilityRole="button" style={[s.tile,{backgroundColor:t.tile}]} onPress={tap}>
   <View style={[s.round,{backgroundColor:t.paper}]}><KeylessIcon name={icon} size={18} color={t.ink}/></View>
   {text(String(value),s.value)}<View style={s.spread}>{text(label,{fontSize:12,color:t.muted})}{text('›')}</View>
 </TouchableOpacity>;
 const pill=(label:string,positive:boolean)=> <View style={[s.statusPill,{backgroundColor:positive?t.mint:t.tile}]}>{text(label.toUpperCase(),{fontSize:10,fontWeight:'700',color:positive?t.green:t.muted})}</View>;
 const outline=(label:string,tap:()=>void)=><TouchableOpacity accessibilityRole="button" style={[s.outline,{borderColor:t.line}]} onPress={tap}>{text(label,s.bold)}</TouchableOpacity>;
 const accountDetails=()=>Alert.alert(accountName||'Account',site+'\nRecovery status: '+state,[{text:'Close'},{text:'View recovery',onPress:()=>go('Recovery')}]);
 return <SafeAreaView style={{flex:1,backgroundColor:t.bg}}><StatusBar style={mode==='dark'?'light':'dark'}/>
 <ScrollView key={p.tab} keyboardShouldPersistTaps="handled" contentContainerStyle={s.content}>
 <View style={s.between}><KeylessIcon name="Brand" color={t.ink} size={28}/><TouchableOpacity accessibilityRole="button" accessibilityLabel="View current sign-in requests" style={[s.glyph,{backgroundColor:t.tile},p.tab==='Home'&&{borderRadius:22,marginRight:44}]} onPress={()=>{if(p.request&&!p.offline&&!p.checking)p.review(p.request);else Alert.alert('Sign-in requests',p.offline?'Request connection unavailable.':p.checking?'Checking for requests.':'No requests waiting.');}}><KeylessIcon name="Bell" color={t.ink} size={22}/>{p.tab==='Home'&&p.request&&!p.checking&&!p.offline&&<View style={s.unread}/>}</TouchableOpacity></View>
 {p.tab!=='Home'&&<>{kicker(p.tab==='Accounts'?'YOUR DIGITAL ACCESS':p.tab==='Recovery'?'RECOVERY CENTRE':'KEYLESS')}<Text accessibilityRole="header" style={[s.title,{color:t.ink}]}>{title}</Text></>}
 {p.tab==='Home'&&<>
 <View style={s.homeHeading}><View style={s.grow}>{kicker(new Date().toLocaleDateString('en-AU',{weekday:'long',day:'numeric',month:'long'}).toUpperCase())}
 <Text accessibilityRole="header" style={[s.greeting,{color:t.ink}]}>{title}</Text></View>
 <TouchableOpacity accessibilityRole="button" accessibilityLabel="Open profile" onPress={()=>go('Settings')} style={s.avatar}>{text(initials,{color:'white',fontWeight:'700'})}<View style={[s.profileDot,{borderColor:t.bg}]}/></TouchableOpacity></View>
 <View style={s.requestCard}>
   <View style={s.requestHead}><View style={[s.dot,{backgroundColor:p.request?'#D7A45F':'#95AE9F'}]}/>{text(p.checking?'Checking connection':p.offline?'Connection unavailable':p.request?'Sign-in waiting':'Sign-in requests',s.inverseLabel)}{p.request&&!p.checking&&!p.offline&&<Text style={s.now}>now</Text>}</View>
   <View style={s.requestBody}><View style={s.appMark}>{text(p.request?.appName?.slice(0,1)||'✓',{color:'#20221D',fontSize:23,fontWeight:'600'})}</View>
   <View style={s.grow}>{text(p.request?.appName||(p.offline?'Connection unavailable':p.checking?'Checking for requests':'You’re all caught up'),s.darkTitle)}{text(p.request?.computerName||'Requests from your computer appear here.',s.darkSub)}</View></View>
   <TouchableOpacity accessibilityRole="button" style={[s.spread,s.requestFoot]} onPress={()=>{if(p.request&&!p.offline&&!p.checking)p.review(p.request);else p.retry();}}>{text(p.request&&!p.offline&&!p.checking?'Review request':'Check for requests',s.inverseLabel)}{text('→',s.darkSub)}</TouchableOpacity>
 </View>
 <TouchableOpacity accessibilityRole="button" style={[box,s.readiness]} onPress={()=>go('Recovery')}>
 <View style={s.homeHeading}><View style={s.grow}>{kicker('YOUR KEYLESS')}{text(ready?'You’re ready to recover':'Review your recovery plan',{...s.lead,marginTop:10})}</View>
 <View style={[s.seal,{backgroundColor:t.mint,borderColor:t.green}]}>{text(ready?'✓':'◎',{color:t.green,fontSize:19})}</View></View>
 {sub(ready?'Your recovery code is verified and ready to use.':'Check the recovery options for this phone.')}
 <View style={[s.spread,{marginTop:8}]}>{sub('Recovery readiness')}{text(state,{color:t.green,fontWeight:'700',fontSize:13})}</View>{progress(ready)}</TouchableOpacity>
 {section('At a glance')}<View style={s.horizontal}>{tile('Accounts',count,'Connected accounts',()=>go('Accounts'))}{tile('Phone',p.devices,'Trusted devices',()=>p.open('devices'))}</View>
 <View style={[s.spread,{marginTop:16}]}><Text accessibilityRole="header" style={[s.activityTitle,{color:t.ink}]}>Recent activity</Text>
 {p.events.length>3&&<TouchableOpacity accessibilityRole="button" onPress={()=>setAllEvents(!allEvents)} style={s.hit}>{text(allEvents?'Show less':'See all',{color:t.green,fontWeight:'700'})}</TouchableOpacity>}</View>
 <View style={box}>{p.events.length?(allEvents?p.events:p.events.slice(0,3)).map((e,i)=><TouchableOpacity key={e.id} accessibilityRole="button" onPress={()=>Alert.alert(e.title,e.computer+' · '+new Date(e.time).toLocaleString())} style={[s.activityRow,{borderTopWidth:i?StyleSheet.hairlineWidth:0,borderColor:t.line}]}>
 <View style={[s.round,{backgroundColor:t.mint}]}>{text(e.title.endsWith('denied')?'×':'✓',{color:t.green,fontSize:18})}</View><View style={s.grow}>{text(e.title,{fontWeight:'700',fontSize:14})}{text(e.computer+' · '+new Date(e.time).toLocaleTimeString(undefined,{hour:'numeric',minute:'2-digit'}),{color:t.muted,fontSize:12,marginTop:4})}</View>{text('›',{color:t.muted})}</TouchableOpacity>):<View style={s.activityRow}><View style={[s.round,{backgroundColor:t.tile}]}><KeylessIcon name="Recovery" size={17} color={t.muted}/></View><View style={s.grow}>{text('No activity yet',s.bold)}{sub('Sign-in decisions appear here during this session.')}</View></View>}</View>
 <View style={s.control}><View accessible={false} style={[s.eye,{borderColor:t.green}]}><View style={[s.pupil,{backgroundColor:t.green}]}/></View><View style={s.grow}>{text('You’re in control',{fontSize:14,fontWeight:'700'})}{text('Keyless only approves actions you confirm.',{fontSize:12,color:t.muted,marginTop:5})}</View></View>
 </>}
 {p.tab==='Accounts'&&<>{sub('Manage where you use Keyless and how you can get back in.')}
 <View style={[s.accountSearch,{backgroundColor:t.tile}]}>
 <View accessible={false} style={[s.lens,{borderColor:t.muted}]}><View style={[s.lensHandle,{backgroundColor:t.muted}]}/></View>
 <TextInput accessibilityLabel="Search accounts" placeholder="Search accounts" placeholderTextColor={t.muted} value={query} onChangeText={setQuery} autoCapitalize="none" autoCorrect={false} style={[s.grow,{fontSize:15,color:t.ink,paddingVertical:10}]}/>
 <TouchableOpacity accessibilityRole="button" accessibilityLabel="Choose account filter" style={s.filterIcon} onPress={()=>Alert.alert('Filter accounts',undefined,['All','Ready to recover','Needs attention'].map(f=>({text:f,onPress:()=>setFilter(f)})))}>
 {[15,10,5].map(width=><View key={width} style={{width,height:1.5,backgroundColor:t.muted}}/>)}</TouchableOpacity></View>
 <View style={s.filterStrip}>{['All','Ready to recover','Needs attention'].map(f=><TouchableOpacity key={f} accessibilityRole="button" accessibilityState={{selected:filter===f}} style={[s.filterPill,{backgroundColor:f===filter?t.ink:t.paper,borderColor:f===filter?t.ink:t.line}]} onPress={()=>setFilter(f)}>
 {text(f,{color:f===filter?t.bg:t.ink,fontSize:12,fontWeight:'500'})}{f==='All'&&<View style={[s.countBadge,{backgroundColor:f===filter?(mode==='dark'?'#DDDCD4':'#41423D'):t.tile}]}>{text(String(accounts.length),{color:f===filter?t.bg:t.ink,fontWeight:'700',fontSize:11})}</View>}</TouchableOpacity>)}</View>
 {preview&&<View style={s.spread}>{kicker('EXAMPLE ACCOUNTS')}<TouchableOpacity onPress={()=>setExamples(false)} accessibilityRole="button" style={s.hit}>{sub('Close preview')}</TouchableOpacity></View>}
 <View style={{borderTopWidth:StyleSheet.hairlineWidth,borderColor:t.line}}>
 {visibleAccounts.map(account=>{
 const positive=account.badge==='Ready to recover', attention=account.badge==='Extra check required'||account.badge==='Needs attention';
 return <TouchableOpacity key={account.handle} accessibilityRole="button" style={[s.serviceRow,{borderColor:t.line}]} onPress={()=>preview?Alert.alert(account.name,'Example account · '+account.handle):accountDetails()}>
 <View style={[s.accountIcon,{backgroundColor:account.color}]}>{text(account.mark,{color:'#FFF',fontWeight:'800',fontSize:20})}</View>
 <View style={[s.grow,{gap:3}]}>{text(account.name,s.bold)}{text(account.handle,{color:t.muted,fontSize:13})}
 <View style={[s.statusPill,{backgroundColor:positive?t.mint:attention?(mode==='light'?'#F2E8DA':'#463622'):t.tile}]}>{text((positive?'●  ':'')+account.badge.toUpperCase(),{color:positive?t.green:attention?(mode==='light'?'#865222':'#E6BD89'):t.muted,fontWeight:'700',letterSpacing:0.6,fontSize:9})}</View></View>{text('›',{fontSize:21})}</TouchableOpacity>})}
 {!visibleAccounts.length&&<View style={s.inset}>{text(accounts.length?'No matching accounts':'No connected accounts yet',s.bold)}{sub(accounts.length?'Try a different filter or search.':'Connect your first account using your computer.')}{!accounts.length&&<TouchableOpacity accessibilityRole="button" style={s.hit} onPress={()=>{setQuery('');setFilter('All');setExamples(true);}}>{text('Preview example accounts',{color:t.green,fontWeight:'600'})}</TouchableOpacity>}</View>}</View>
 {outline('＋   Connect an account',()=>Alert.alert('Connect an account','Pair your computer using its Keyless pairing code.',[{text:'Cancel'},{text:'Scan pairing code',onPress:p.connect}]))}
 {text('Recovery availability depends on each connected service. Some services may require additional verification.',{textAlign:'center',alignSelf:'center',maxWidth:340,fontSize:12,lineHeight:18,color:t.muted,paddingHorizontal:8,marginBottom:6})}</>}
 {p.tab==='Recovery'&&<>{sub('Review how you can prove it’s you and get back into eligible accounts.')}
 <View style={[s.darkCard,s.requestBody]}><View style={[s.round,{backgroundColor:'#E1ECE4'}]}><KeylessIcon name="Recovery" color="#426D57" size={20}/></View>
 <View style={[s.grow,{gap:7}]}>{pill(state,ready)}{text(ready?'Your backup plan is ready':'Review your backup plan',s.darkTitle)}{text(p.recovery?.origin||'Recovery status is unconfirmed.',s.darkSub)}</View></View>
 {section('Your recovery options')}<View style={box}>{row('▣','Trusted devices',p.devices+' paired computers',()=>p.open('devices'))}{row('⚿','Emergency backup',state,()=>p.open('recovery'))}</View>
 <TouchableOpacity accessibilityRole="button" style={[box,s.inset,{backgroundColor:t.mint}]} onPress={()=>setPractice((practice+1)%4)}>{text(['See how recovery works','1. Find your saved recovery code','2. Start recovery on your computer','3. Review the request on your new phone'][practice],s.bold)}{sub(['Walk through the steps without changing your account.','Keep your recovery code private.','Use the computer where you set up recovery.','Check the details before you confirm.'][practice])}{text(['Start practice   →','Continue   →','Continue   →','Finish practice   ✓'][practice],s.small)}</TouchableOpacity>
 {section('Account coverage')}<View style={[box,s.inset]}>{text((ready?'1':'0')+' of '+count+' with confirmed recovery',s.bold)}{progress(ready)}</View>
 {outline('Recover access on a new phone',()=>p.open('replace'))}</>}
 {p.tab==='Settings'&&<><TouchableOpacity accessibilityRole="button" onPress={editProfile} style={[box,s.profile]}>
 <View style={s.avatar}>{text(initials,{color:'white',fontWeight:'700'})}</View><View style={s.grow}>{text(name||'Your profile',s.bold)}{sub('Keyless identity on this phone')}</View>{text('›')}</TouchableOpacity>
 {edit&&<View style={[box,s.inset]}>{text('Name on this phone',s.bold)}<TextInput accessibilityLabel="Display name" value={draft} onChangeText={setDraft} maxLength={48} style={[s.search,{backgroundColor:t.tile,color:t.ink}]}/><View style={s.wrap}>{chip('Save',true,async()=>{try{await AsyncStorage.setItem('keyless.ui.displayName',draft.trim());setName(draft.trim());setEdit(false);}catch{Alert.alert('Could not save name');}})}{chip('Cancel',false,()=>setEdit(false))}</View></View>}
 {kicker('PREFERENCES')}<View style={box}>{row('♙','Personal information',name||'Name on this phone',editProfile)}{row('◎','Phone identity','View verification code',()=>p.open('identity'))}{row('⌾','Biometric approval','How approval works',()=>p.open('about'))}{row('◌','Sign-in notifications','Check requests in Keyless',()=>p.open('help'))}{row('◈','Recovery preferences','Manage your backup plan',()=>go('Recovery'))}</View>
 {kicker('APPEARANCE')}<View style={s.horizontal}>{(['light','dark'] as const).map(m=><TouchableOpacity key={m} accessibilityRole="radio" accessibilityState={{checked:mode===m}} style={[s.appearance,{backgroundColor:t.paper,borderColor:mode===m?t.green:t.line}]} onPress={async()=>{try{await AsyncStorage.setItem('keyless.ui.appearance',m);setMode(m);}catch{Alert.alert('Could not save appearance');}}}>{text(m==='light'?'☼   Light':'☾   Dark',s.bold)}{text(mode===m?'◉':'○',{color:t.green})}</TouchableOpacity>)}</View>
 {kicker('SUPPORT')}<View style={box}>{row('?','Help and support','Connection, approvals and recovery',()=>p.open('help'))}{row('◎','About Keyless','Privacy and phone keys',()=>p.open('about'))}{row('▦','Independent sign-in test','Open the demonstration scanner',()=>p.open('independent'))}{__DEV__&&row('▣','Computer setup trust','Review setup authority',()=>p.open('trust'))}{__DEV__&&row('↗','Hosted test tools','Test the hosted connection',()=>p.open('tests'))}</View></>}
 </ScrollView><View style={[s.nav,{borderColor:t.line}]}>{tabs.map((tab)=><TouchableOpacity key={tab} accessibilityRole="tab" accessibilityState={{selected:p.tab===tab}} style={s.tab} onPress={()=>go(tab)}><KeylessIcon name={tab} size={21} color={p.tab===tab?t.ink:t.muted}/>{text(tab,{fontSize:12,color:p.tab===tab?t.ink:t.muted,fontWeight:p.tab===tab?'700':'400'})}</TouchableOpacity>)}</View></SafeAreaView>;
}
const s=StyleSheet.create({
 accountSearch:{flexDirection:'row',alignItems:'center',gap:12,paddingLeft:16,minHeight:46,borderRadius:14,marginTop:12},lens:{height:13,width:13,borderRadius:7,borderWidth:1.6},lensHandle:{position:'absolute',height:1.6,width:7,right:-5,bottom:-2,transform:[{rotate:'45deg'}]},filterIcon:{width:44,minHeight:44,alignItems:'center',justifyContent:'center',gap:3},filterStrip:{flexDirection:'row',gap:7,flexWrap:'wrap',marginVertical:4},filterPill:{minHeight:35,borderWidth:1,borderRadius:22,flexDirection:'row',alignItems:'center',justifyContent:'center',gap:4,paddingHorizontal:11},countBadge:{borderRadius:10,minWidth:17,paddingHorizontal:4,alignItems:'center'},serviceRow:{flexDirection:'row',alignItems:'center',gap:12,minHeight:86,paddingVertical:12,paddingHorizontal:2,borderBottomWidth:StyleSheet.hairlineWidth},

 homeHeading:{flexDirection:'row',alignItems:'flex-start',gap:12},greeting:{fontSize:34,lineHeight:36,letterSpacing:-1.6,fontWeight:'700',marginTop:11,marginBottom:8},profileDot:{position:'absolute',right:0,bottom:0,width:10,height:10,borderWidth:2,borderRadius:5,backgroundColor:'#78A58C'},unread:{position:'absolute',right:4,top:3,width:6,height:6,borderRadius:3,backgroundColor:'#C85640'},now:{marginLeft:'auto',color:'#B8B7AE',fontSize:12},readiness:{padding:19,gap:10,marginTop:4},seal:{width:40,height:40,borderRadius:20,borderWidth:StyleSheet.hairlineWidth,alignItems:'center',justifyContent:'center'},activityTitle:{fontSize:18,fontWeight:'600',letterSpacing:-0.5},activityRow:{flexDirection:'row',alignItems:'center',gap:11,minHeight:62,paddingVertical:12,paddingHorizontal:14},control:{flexDirection:'row',alignItems:'center',gap:14,paddingHorizontal:10,paddingVertical:16},eye:{width:18,height:13,borderRadius:9,borderWidth:1.5,alignItems:'center',justifyContent:'center'},pupil:{height:5,width:5,borderRadius:3},

 spread:{flexDirection:'row',alignItems:'center',justifyContent:'space-between'},round:{width:34,height:34,borderRadius:17,alignItems:'center',justifyContent:'center'},statusPill:{alignSelf:'flex-start',paddingHorizontal:8,paddingVertical:4,borderRadius:6},outline:{marginVertical:8,minHeight:50,alignItems:'center',justifyContent:'center',borderWidth:1,borderRadius:14},requestCard:{backgroundColor:'#191A17',borderRadius:20,overflow:'hidden',marginTop:8},requestHead:{paddingHorizontal:16,minHeight:43,flexDirection:'row',alignItems:'center',gap:8,borderBottomWidth:1,borderBottomColor:'#30312D'},dot:{width:8,height:8,borderRadius:4},inverseLabel:{color:'#F6F6F0',fontSize:14,fontWeight:'600'},requestBody:{flexDirection:'row',alignItems:'center',gap:13,padding:17},appMark:{width:45,height:45,borderRadius:12,alignItems:'center',justifyContent:'center',backgroundColor:'#F0F0E9'},requestFoot:{paddingHorizontal:16,minHeight:45,backgroundColor:'#272823'},accountIcon:{height:46,width:46,borderRadius:12,justifyContent:'center',alignItems:'center'},profile:{flexDirection:'row',alignItems:'center',padding:16,gap:13,marginVertical:10},appearance:{flex:1,borderRadius:14,borderWidth:1,minHeight:52,paddingHorizontal:14,flexDirection:'row',alignItems:'center',justifyContent:'space-between'},

 content:{paddingHorizontal:20,paddingBottom:32,gap:10},between:{minHeight:62,marginBottom:10,flexDirection:'row',alignItems:'center',justifyContent:'space-between'},titleRow:{flexDirection:'row',alignItems:'center',gap:12,justifyContent:'space-between'},title:{fontSize:34,lineHeight:38,fontWeight:'500',letterSpacing:-1.3,flexShrink:1},avatar:{width:44,height:44,borderRadius:22,backgroundColor:'#23251F',alignItems:'center',justifyContent:'center'},section:{fontSize:19,fontWeight:'600',marginTop:14},darkCard:{backgroundColor:'#20221D',borderRadius:19,padding:20,gap:8,marginTop:6},darkTitle:{color:'#FFF',fontSize:19,fontWeight:'600'},darkSub:{color:'#D9DCD1',fontSize:14,lineHeight:20},lead:{fontSize:20,fontWeight:'600'},box:{borderWidth:1,borderRadius:17,overflow:'hidden'},inset:{padding:17,gap:9},row:{padding:13,flexDirection:'row',alignItems:'center',gap:11,minHeight:62,borderBottomWidth:StyleSheet.hairlineWidth},glyph:{height:36,width:36,borderRadius:12,alignItems:'center',justifyContent:'center'},grow:{flex:1},bold:{fontSize:16,fontWeight:'600'},small:{fontSize:14,fontWeight:'600',marginTop:5},bars:{flexDirection:'row',gap:4},bar:{flex:1,height:4,borderRadius:2},horizontal:{flexDirection:'row',gap:9},tile:{flex:1,padding:16,minHeight:136,borderRadius:18,justifyContent:'space-between'},value:{fontSize:26,fontWeight:'600'},wrap:{flexDirection:'row',flexWrap:'wrap',gap:6},search:{padding:13,minHeight:46,borderRadius:12,fontSize:16,marginTop:5},chip:{paddingHorizontal:13,minHeight:44,borderWidth:1,borderRadius:15,justifyContent:'center'},nav:{flexDirection:'row',borderTopWidth:StyleSheet.hairlineWidth},tab:{flex:1,minHeight:58,alignItems:'center',justifyContent:'center',gap:2},hit:{minHeight:44,justifyContent:'center'}
});
