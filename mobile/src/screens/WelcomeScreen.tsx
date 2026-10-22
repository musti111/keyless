import RecoveryEntryScreen from './RecoveryEntryScreen';
import { useState } from 'react';
import { SafeAreaView, ScrollView, StyleSheet, Text, TouchableOpacity, View } from 'react-native';
import { StatusBar } from 'expo-status-bar';

export default function WelcomeScreen({onContinue,returning=false}:{onContinue:()=>void;returning?:boolean}) {
  const [help,setHelp]=useState(false),[recover,setRecover]=useState(false);
  if(recover)return <RecoveryEntryScreen onClose={()=>setRecover(false)}/>;
  return <SafeAreaView style={styles.page}>
    <StatusBar style="dark"/>
    <ScrollView contentContainerStyle={styles.content}>
      <View style={styles.header}><Text style={styles.wordmark}>Keyless</Text><TouchableOpacity accessibilityRole="button" accessibilityState={{expanded:help}} accessibilityLabel="About Keyless" style={styles.helpButton} onPress={()=>setHelp(!help)}><Text style={styles.helpSymbol}>?</Text></TouchableOpacity></View>
      <View style={styles.introduction}>
        <Text style={styles.eyebrow}>{returning?'YOUR PHONE IS SET UP':'WELCOME TO KEYLESS'}</Text>
        <Text accessibilityRole="header" style={styles.title}>{returning?'Welcome\nback.':'Make this\nyour key.'}</Text>
        <Text style={styles.description}>{returning?'Open Keyless to review sign-ins and manage your connected computers.':'Set up this phone to review and approve sign-ins to your connected computers.'}</Text>
      </View>
      <View style={styles.access}>
        <View style={styles.accessTop}><View style={styles.logo}><Text style={styles.logoText}>K</Text></View><View style={styles.accessLabel}><Text style={styles.accessTitle}>{returning?'This phone':'Your next step'}</Text><Text style={styles.accessSubtitle}>{returning?'Existing setup saved':'Set up your phone'}</Text></View></View>
        <View style={styles.rule}/>
        <Text style={styles.accessDescription}>{returning?'Your saved setup stays in place. You approve each sign-in separately.':'We’ll guide you through creating your phone key and connecting a computer.'}</Text>
        <TouchableOpacity accessibilityRole="button" style={styles.open} onPress={onContinue}><Text style={styles.openText}>{returning?'Open Keyless':'Get started'}</Text><Text style={styles.arrow}>→</Text></TouchableOpacity>
      </View>
      <TouchableOpacity accessibilityRole="button" style={styles.existing} onPress={()=>setRecover(true)}><Text style={styles.existingText}>I already have a Keyless identity</Text><Text style={styles.existingHint}>Recover access on this phone</Text></TouchableOpacity>
      <View style={styles.bottom}>
        <Text style={styles.bottomTitle}>You decide what gets access.</Text>
        <Text style={styles.bottomText}>Review the website and computer before approving a request on your phone.</Text>
      </View>
      {help?<View style={styles.help}><Text style={styles.helpTitle}>About this screen</Text><Text style={styles.helpText}>This opens the Keyless app on this phone. It does not sign you into a website or grant access to an account. Website sign-ins require a separate request and your approval.</Text></View>:null}
    </ScrollView>
  </SafeAreaView>;
}
const styles=StyleSheet.create({existing:{paddingVertical:18,minHeight:64},existingText:{fontSize:16,fontWeight:'600',color:'#244BC0',textAlign:'center'},existingHint:{fontSize:14,color:'#595963',textAlign:'center',marginTop:6},
 page:{flex:1,backgroundColor:'#F7F7FA'},content:{flexGrow:1,paddingHorizontal:26,paddingTop:16,paddingBottom:30},header:{flexDirection:'row',alignItems:'center',justifyContent:'space-between'},wordmark:{fontSize:28,fontWeight:'700',color:'#111',letterSpacing:-1},helpButton:{width:44,height:44,borderWidth:1,borderColor:'#DADAE1',borderRadius:22,alignItems:'center',justifyContent:'center'},helpSymbol:{fontSize:19,color:'#44444C'},introduction:{paddingTop:38,paddingBottom:30},eyebrow:{fontSize:10,letterSpacing:1.5,fontWeight:'600',color:'#595963'},title:{fontSize:58,lineHeight:61,fontWeight:'700',letterSpacing:-2.5,color:'#111',marginTop:16},description:{fontSize:17,lineHeight:25,color:'#66666F',marginTop:18,maxWidth:340},access:{backgroundColor:'#111',borderRadius:24,padding:22},accessTop:{flexDirection:'row',alignItems:'center',gap:14},logo:{width:46,height:46,borderRadius:15,backgroundColor:'#FFF',alignItems:'center',justifyContent:'center'},logoText:{fontSize:25,fontWeight:'700',color:'#111'},accessLabel:{flex:1},accessTitle:{fontSize:18,fontWeight:'600',color:'#FFF'},accessSubtitle:{fontSize:13,color:'#B8B8BF',marginTop:4},rule:{height:1,backgroundColor:'#343438',marginVertical:20},accessDescription:{fontSize:15,lineHeight:22,color:'#C8C8CF'},open:{marginTop:24,backgroundColor:'#FFF',borderRadius:14,minHeight:54,paddingHorizontal:18,paddingVertical:14,flexDirection:'row',alignItems:'center',justifyContent:'space-between',gap:12},openText:{fontSize:17,fontWeight:'600',color:'#111',flex:1},arrow:{fontSize:23,color:'#111'},bottom:{marginTop:'auto',paddingTop:32,paddingBottom:8},bottomTitle:{fontSize:15,fontWeight:'600',color:'#44444C'},bottomText:{fontSize:14,lineHeight:21,color:'#595963',marginTop:8},help:{paddingTop:20,borderTopWidth:1,borderColor:'#DADAE1',marginTop:16},helpTitle:{fontSize:16,fontWeight:'600',color:'#111'},helpText:{fontSize:14,lineHeight:21,color:'#66666F',marginTop:8}
});
