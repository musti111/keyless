import * as Auth from 'expo-local-authentication';
import { useState, useRef } from 'react';
import { SafeAreaView, ScrollView, StyleSheet, Text, TouchableOpacity, View } from 'react-native';
import { StatusBar } from 'expo-status-bar';
import RecoveryEntryScreen from './RecoveryEntryScreen';

export default function WelcomeScreen({ onContinue, returning = false }: {
  onContinue: () => void;
  returning?: boolean;
}) {
  const [recover, setRecover] = useState(false);
  const lock=useRef(false);
  const [notice,setNotice]=useState(''),[busy,setBusy]=useState(false);
  async function unlock(){
    if(lock.current)return;
    lock.current=true;setBusy(true);setNotice('');
    try{
      const result=await Auth.authenticateAsync({promptMessage:'Sign in to Keyless',fallbackLabel:'Use passcode',cancelLabel:'Cancel'});
      if(result.success)onContinue();
      else setNotice('Sign-in cancelled or unsuccessful. Try again.');
    }catch{setNotice('Check your phone security settings and try again.');}
    finally{lock.current=false;setBusy(false);}
  }
  if (recover) return <RecoveryEntryScreen onClose={() => setRecover(false)} />;

  return <View style={styles.page}>
    <StatusBar style="light"/>
    <View pointerEvents="none" style={StyleSheet.absoluteFill}>
      {['#122960','#1746B9','#3364F5','#83ADFF','#C5E3FF','#507BF4','#173DA6','#112962','#091938'].map((color,i)=>
        <View key={color} style={{position:'absolute',width:'170%',height:'90%',borderRadius:260,backgroundColor:color,left:((-106+i*5)+'%') as import('react-native').DimensionValue,top:((-58+i*5)+'%') as import('react-native').DimensionValue,transform:[{rotate:'-36deg'}]}}/>)}
    </View>
    <SafeAreaView style={{flex:1}}>
      <ScrollView contentContainerStyle={styles.content} bounces={false}>
        <Text style={styles.wordmark}>Keyless</Text>
        <View style={{flex:1,minHeight:145}}/>
        <View style={styles.actions}>
          <Text accessibilityRole="header" style={styles.title}>{returning?'Welcome back':'Welcome to Keyless'}</Text>
          <Text style={styles.description}>{returning?'Use Face ID or your passcode to open Keyless.':'Set up this phone to approve sign-ins, or recover your existing access.'}</Text>
          {notice?<Text accessibilityRole="alert" style={styles.description}>{notice}</Text>:null}
          <TouchableOpacity accessibilityRole="button" disabled={busy} style={styles.primary} onPress={()=>returning?void unlock():onContinue()}>
            <Text style={styles.primaryText}>{busy?'Signing in...':returning?'Sign in':'Sign up'}</Text>
          </TouchableOpacity>
          <TouchableOpacity accessibilityRole="button" disabled={busy} style={styles.recovery} onPress={()=>returning?setNotice('This phone already has a Keyless identity. To create another, use a phone without an existing setup.'):setRecover(true)}>
            <Text style={styles.recoveryText}>{returning?'Sign up':'Sign in with recovery'}</Text>
          </TouchableOpacity>
        </View>
      </ScrollView>
    </SafeAreaView>
  </View>;
}

const styles = StyleSheet.create({
  page: { flex: 1, backgroundColor: '#071535' },
  content: { flexGrow: 1, paddingHorizontal: 18, paddingTop: 24, paddingBottom: 28, width: '100%', maxWidth: 540, alignSelf: 'center' },
  wordmark: { fontSize: 31, fontWeight: '700', letterSpacing: -1, color: '#FFFFFF', marginLeft: 10 },
  title: { fontSize: 30, fontWeight: '700', letterSpacing: -1.2, color: '#111111' },
  description: { fontSize: 17, lineHeight: 25, color: '#595963', marginTop: 14 },
  actions: { backgroundColor: 'white', borderRadius: 26, padding: 24, paddingBottom: 10 },
  primary: { marginTop: 24, minHeight: 56, paddingHorizontal: 24, paddingVertical: 17, borderRadius: 16, backgroundColor: '#111111', alignItems: 'center', justifyContent: 'center' },
  primaryText: { fontSize: 17, fontWeight: '600', color: '#FFFFFF', textAlign: 'center' },
  recovery: { minHeight: 48, paddingVertical: 16, paddingHorizontal: 8, marginTop: 8, alignItems: 'center', justifyContent: 'center' },
  recoveryText: { fontSize: 16, fontWeight:'600', color: '#173DA6', textAlign: 'center' },
});
