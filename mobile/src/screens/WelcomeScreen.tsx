import SignupTour from './SignupTour';
import * as Auth from 'expo-local-authentication';
import { useRef, useState } from 'react';
import { SafeAreaView, ScrollView, StyleSheet, Text, TouchableOpacity, View } from 'react-native';
import { StatusBar } from 'expo-status-bar';
import RecoveryEntryScreen from './RecoveryEntryScreen';

type Props = { onContinue: () => void; onFinishSignup: () => Promise<void>; returning?: boolean };

function KeyMark() {
  return <View accessible={false} style={styles.disc}>
    {[8, 17, 11].map((height, i) => <View key={i} style={{height, width: 2, backgroundColor: '#272820'}} />)}
  </View>;
}

export default function WelcomeScreen({ onContinue, onFinishSignup, returning = false }: Props) {
  const [page, setPage] = useState<'welcome' | 'help' | 'signup' | 'recovery'>('welcome');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);
  const lock = useRef(false);

  async function unlock() {
    if (lock.current) return;
    lock.current = true;
    setBusy(true);
    setNotice('');
    try {
      const result = await Auth.authenticateAsync({
        promptMessage: 'Sign in to Keyless', fallbackLabel: 'Use passcode', cancelLabel: 'Cancel',
      });
      if (result.success) onContinue();
      else setNotice('Sign-in did not finish. Tap Sign in to try again.');
    } catch {
      setNotice('Check your phone security settings and try again.');
    } finally {
      lock.current = false;
      setBusy(false);
    }
  }

  if (page === 'signup') return <SignupTour onBack={()=>setPage('welcome')} onFinish={onFinishSignup}/>;
  if (page === 'recovery') return <RecoveryEntryScreen onClose={() => setPage('welcome')} />;
  const help = page === 'help';
  const heading = help ? 'How Keyless works' : 'Your digital life.\nAlways yours.';
  const description = help
    ? 'Connect a computer to this phone. When a website requests a sign-in, review the website and computer in Keyless before you approve.'
    : 'Sign in to Keyless or set up your phone for the first time.';
  function signIn() {
    if (returning) void unlock();
    else setPage('recovery');
  }

  function signUp() {
    setNotice('');
    setPage('signup');
  }
  return <SafeAreaView style={styles.page}>
    <StatusBar style="light" />
    <ScrollView contentContainerStyle={styles.content} bounces={false}>
      <View style={styles.mast}>
        <Text style={styles.brand}>Keyless</Text>
        {!help && <TouchableOpacity accessibilityRole="button" disabled={busy} style={styles.signIn} onPress={signIn}>
          <Text style={styles.signInText}>{busy ? 'Signing in…' : 'Sign in'}</Text>
        </TouchableOpacity>}
      </View>
      <View style={styles.hero}>
        <View style={styles.outer}><View style={styles.inner}><KeyMark /></View></View>
      </View>
      <Text style={styles.kicker}>{help ? 'KEYLESS' : 'WELCOME TO KEYLESS'}</Text>
      <Text accessibilityRole="header" style={styles.title}>{heading}</Text>
      <Text style={styles.description}>{description}</Text>
      <View style={styles.actions}>
        {!!notice && <Text accessibilityRole="alert" style={styles.notice}>{notice}</Text>}
        <TouchableOpacity accessibilityRole="button" disabled={busy} style={styles.primary}
          onPress={() => help ? setPage('welcome') : signUp()}>
          <Text style={styles.primaryText}>{help ? 'Back' : 'Sign up'}</Text><Text style={styles.primaryText}>→</Text>
        </TouchableOpacity>
        {!help && <TouchableOpacity accessibilityRole="button" disabled={busy} style={styles.secondary}
          onPress={() => { setNotice(''); setPage('help'); }}>
          <Text style={styles.secondaryText}>How Keyless works</Text>
        </TouchableOpacity>}
        {!help && !returning && <TouchableOpacity accessibilityRole="button" style={styles.secondary} onPress={() => setPage('recovery')}>
          <Text style={styles.secondaryText}>Recover access on a new phone</Text>
        </TouchableOpacity>}
      </View>
    </ScrollView>
  </SafeAreaView>;
}

const styles = StyleSheet.create({
  page: { flex: 1, backgroundColor: '#131410' },
  content: { flexGrow: 1, width: '100%', maxWidth: 520, alignSelf: 'center', paddingHorizontal: 28, paddingBottom: 16 },
  mast: { flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between', minHeight: 58 },
  brand: { fontSize: 21, fontWeight: '700', color: '#F7F7F0' },
  signIn: { minHeight: 44, justifyContent: 'center', paddingHorizontal: 12 },
  signInText: { color: '#FFFFFF', fontSize: 17, fontWeight: '600' },
  hero: { flexGrow: 1, minHeight: 185, alignItems: 'center', justifyContent: 'center', paddingVertical: 16 },
  outer: { width: 168, height: 168, borderRadius: 84, borderWidth: 1, borderColor: '#373831', alignItems: 'center', justifyContent: 'center' },
  inner: { width: 116, height: 116, borderRadius: 58, borderWidth: 1, borderColor: '#46473C', alignItems: 'center', justifyContent: 'center' },
  disc: { width: 64, height: 64, borderRadius: 32, backgroundColor: '#F2F2E9', alignItems: 'center', justifyContent: 'center', flexDirection: 'row', gap: 3 },
  kicker: { color: '#BFBFB2', fontSize: 11, letterSpacing: 1.5, fontWeight: '600' },
  title: { marginTop: 10, color: '#FAFAF6', fontSize: 40, fontWeight: '600', letterSpacing: -1.7 },
  description: { marginTop: 12, color: '#C9C9BE', fontSize: 17, lineHeight: 25 },
  actions: { marginTop: 32, gap: 2 },
  primary: { minHeight: 54, paddingHorizontal: 20, borderRadius: 14, backgroundColor: '#FAFAF6', alignItems: 'center', flexDirection: 'row', justifyContent: 'space-between' },
  primaryText: { color: '#171813', fontSize: 18, fontWeight: '600' },
  secondary: { minHeight: 48, justifyContent: 'center', padding: 10 },
  secondaryText: { color: '#C3C3CB', fontSize: 16, textAlign: 'center' },
  notice: { color: '#FFFFFF', fontSize: 16, textAlign: 'center', marginBottom: 10 },
});
