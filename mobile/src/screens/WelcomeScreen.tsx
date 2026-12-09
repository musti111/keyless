import * as Auth from 'expo-local-authentication';
import { useEffect, useRef, useState } from 'react';
import { SafeAreaView, ScrollView, StyleSheet, Text, TouchableOpacity, View } from 'react-native';
import { StatusBar } from 'expo-status-bar';
import RecoveryEntryScreen from './RecoveryEntryScreen';

type Props = { onContinue: () => void; returning?: boolean };

function KeyIcon() {
  return <View accessible={false} style={styles.iconTile}>
    <View style={styles.key}>
      <View style={styles.ring} />
      <View style={styles.shaft} />
      <View style={styles.tooth} />
    </View>
  </View>;
}

export default function WelcomeScreen({ onContinue, returning = false }: Props) {
  const [page, setPage] = useState<'welcome' | 'help' | 'recovery'>('welcome');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);
  const [faceID, setFaceID] = useState(false);
  const lock = useRef(false);

  useEffect(() => {
    let active = true;
    if (returning) {
      Promise.all([Auth.supportedAuthenticationTypesAsync(), Auth.isEnrolledAsync()])
        .then(([types, enrolled]) => {
          if (active) setFaceID(enrolled && types.includes(Auth.AuthenticationType.FACIAL_RECOGNITION));
        }).catch(() => {});
    }
    return () => { active = false; };
  }, [returning]);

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

  if (page === 'recovery') return <RecoveryEntryScreen onClose={() => setPage('help')} />;
  const help = page === 'help';
  const heading = help ? 'How Keyless works' : returning ? 'Welcome back.' : 'Your phone\nis your key.';
  const description = help
    ? 'Connect a computer to this phone. When a website requests a sign-in, review the website and computer in Keyless before you approve.'
    : returning ? 'Unlock Keyless to see your devices and review sign-in requests.'
    : 'Connect your computer and approve sign-ins from this phone.';
  const action = help ? 'Back' : returning ? (faceID ? 'Sign in with Face ID' : 'Sign in') : 'Get started';

  return <SafeAreaView style={styles.page}>
    <StatusBar style="light" />
    <ScrollView contentContainerStyle={styles.content} bounces={false}>
      <View style={styles.hero}>
        <KeyIcon />
        <Text accessibilityRole="header" style={styles.title}>{heading}</Text>
        <Text style={styles.description}>{description}</Text>
      </View>
      <View style={styles.actions}>
        {!!notice && <Text accessibilityRole="alert" style={styles.notice}>{notice}</Text>}
        <TouchableOpacity accessibilityRole="button" disabled={busy} style={styles.primary}
          onPress={() => help ? setPage('welcome') : returning ? void unlock() : onContinue()}>
          <Text style={styles.primaryText}>{busy ? 'Signing in…' : action}</Text>
        </TouchableOpacity>
        {!help && <TouchableOpacity accessibilityRole="button" disabled={busy} style={styles.secondary}
          onPress={() => { setNotice(''); setPage('help'); }}>
          <Text style={styles.secondaryText}>How Keyless works</Text>
        </TouchableOpacity>}
        {help && !returning && <TouchableOpacity accessibilityRole="button" style={styles.secondary}
          onPress={() => setPage('recovery')}>
          <Text style={styles.secondaryText}>Sign in with recovery</Text>
        </TouchableOpacity>}
      </View>
    </ScrollView>
  </SafeAreaView>;
}

const styles = StyleSheet.create({
  page: { flex: 1, backgroundColor: '#0A0A0D' },
  content: { flexGrow: 1, width: '100%', maxWidth: 520, alignSelf: 'center', paddingHorizontal: 28, paddingBottom: 16 },
  hero: { flexGrow: 1, justifyContent: 'center', alignItems: 'center', paddingVertical: 44 },
  iconTile: { width: 76, height: 76, borderRadius: 23, backgroundColor: '#19191D', alignItems: 'center', justifyContent: 'center' },
  key: { width: 32, height: 18, transform: [{ rotate: '45deg' }] },
  ring: { position: 'absolute', left: 0, top: 1, width: 16, height: 16, borderRadius: 8, borderWidth: 2, borderColor: '#FAFAFC' },
  shaft: { position: 'absolute', left: 15, top: 8, width: 16, height: 2, backgroundColor: '#FAFAFC' },
  tooth: { position: 'absolute', right: 1, top: 8, width: 2, height: 7, backgroundColor: '#FAFAFC' },
  title: { marginTop: 28, fontSize: 39, fontWeight: '700', letterSpacing: -1.4, color: '#FAFAFC', textAlign: 'center' },
  description: { maxWidth: 330, marginTop: 14, fontSize: 17, lineHeight: 25, textAlign: 'center', color: '#BCBCC5' },
  actions: { gap: 6 },
  primary: { minHeight: 54, padding: 15, borderRadius: 15, backgroundColor: '#FAFAFC', justifyContent: 'center' },
  primaryText: { color: '#111114', textAlign: 'center', fontSize: 17, fontWeight: '600' },
  secondary: { minHeight: 48, justifyContent: 'center', padding: 10 },
  secondaryText: { color: '#C3C3CB', fontSize: 16, textAlign: 'center' },
  notice: { color: '#FFFFFF', fontSize: 16, textAlign: 'center', marginBottom: 10 },
});
