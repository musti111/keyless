import { useState } from 'react';
import { SafeAreaView, ScrollView, StyleSheet, Text, TouchableOpacity, View } from 'react-native';
import { StatusBar } from 'expo-status-bar';
import RecoveryEntryScreen from './RecoveryEntryScreen';

export default function WelcomeScreen({ onContinue, returning = false }: {
  onContinue: () => void;
  returning?: boolean;
}) {
  const [recover, setRecover] = useState(false);
  if (recover) return <RecoveryEntryScreen onClose={() => setRecover(false)} />;

  return <SafeAreaView style={styles.page}>
    <StatusBar style="dark" />
    <ScrollView contentContainerStyle={styles.content}>
      <Text style={styles.wordmark}>Keyless</Text>
      <View style={styles.introduction}>
        <Text accessibilityRole="header" style={styles.title}>
          {returning ? 'Welcome back.' : 'Welcome to Keyless.'}
        </Text>
        <Text style={styles.description}>Approve sign-ins from your phone.</Text>
      </View>
      <View style={styles.actions}>
        <TouchableOpacity accessibilityRole="button" style={styles.primary} onPress={onContinue}>
          <Text style={styles.primaryText}>{returning ? 'Open Keyless' : 'Get started'}</Text>
        </TouchableOpacity>
        {!returning && <TouchableOpacity accessibilityRole="button" style={styles.recovery} onPress={() => setRecover(true)}>
          <Text style={styles.recoveryText}>Recover existing access</Text>
        </TouchableOpacity>}
      </View>
    </ScrollView>
  </SafeAreaView>;
}

const styles = StyleSheet.create({
  page: { flex: 1, backgroundColor: '#F7F7FA' },
  content: { flexGrow: 1, paddingHorizontal: 28, paddingTop: 24, paddingBottom: 28, width: '100%', maxWidth: 540, alignSelf: 'center' },
  wordmark: { fontSize: 24, fontWeight: '700', letterSpacing: -0.8, color: '#111111' },
  introduction: { flex: 1, justifyContent: 'center', paddingVertical: 64 },
  title: { fontSize: 38, fontWeight: '700', letterSpacing: -1.2, color: '#111111' },
  description: { fontSize: 17, lineHeight: 25, color: '#595963', marginTop: 14 },
  actions: { paddingTop: 24 },
  primary: { minHeight: 56, paddingHorizontal: 24, paddingVertical: 17, borderRadius: 16, backgroundColor: '#111111', alignItems: 'center', justifyContent: 'center' },
  primaryText: { fontSize: 17, fontWeight: '600', color: '#FFFFFF', textAlign: 'center' },
  recovery: { minHeight: 48, paddingVertical: 16, paddingHorizontal: 8, marginTop: 8, alignItems: 'center', justifyContent: 'center' },
  recoveryText: { fontSize: 15, color: '#595963', textAlign: 'center' },
});
