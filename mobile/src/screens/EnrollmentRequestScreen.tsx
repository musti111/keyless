import { useEffect, useRef, useState } from 'react';
import { StatusBar } from 'expo-status-bar';
import {
  ActivityIndicator,
  SafeAreaView,
  ScrollView,
  StyleSheet,
  Text,
  TouchableOpacity,
  View,
} from 'react-native';

// The controller must validate the signed request before presenting this screen.
// Names are descriptive; the exact origin and computer ID identify the request.
export type EnrollmentDisplayRequest = Readonly<{
  transactionId: string;
  appName: string;
  origin: string;
  computerName: string;
  desktopDeviceId: string;
  expiresAt: number;
}>;

type Props = {
  request: EnrollmentDisplayRequest;
  stage: 'review' | 'approving' | 'waitingForDesktop' | 'complete';
  error?: string;
  // Resolve only after the phone confirmation/proof has been handled.
  // Do not set complete until the website confirms successful pin persistence.
  onApprove: (transactionId: string) => Promise<void>;
  onCancel: (transactionId: string) => void;
  onDone: () => void;
};

export default function EnrollmentRequestScreen(props: Props) {
  // A changed transaction must mount a new component with key={transactionId}.
  // Snapshot what the user saw so an in-flight update cannot change approval targets.
  const [request] = useState(() => ({ ...props.request }));
  const [now, setNow] = useState(Date.now);
  const [localError, setLocalError] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const locked = useRef(false);
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => { alive.current = false; clearInterval(timer); };
  }, []);
  const expired = !Number.isSafeInteger(request.expiresAt) || now >= request.expiresAt;
  const changed = Object.keys(request).some(key =>
    request[key as keyof EnrollmentDisplayRequest] !== props.request[key as keyof EnrollmentDisplayRequest]);
  const complete = props.stage === 'complete' && !changed;
  const pending = submitting || props.stage === 'approving' || props.stage === 'waitingForDesktop';
  const blocked = changed || expired || pending || complete;
  async function approve() {
    if (blocked || locked.current || Date.now() >= request.expiresAt) return;
    locked.current = true;
    setSubmitting(true);
    setLocalError('');
    try {
      await props.onApprove(request.transactionId);
    } catch (error) {
      const message = error instanceof Error ? error.message : '';
      const allowed = /^KEYLESS_SETUP:(REVIEW|CONTEXT|IDENTITY_READ|IDENTITY_FORMAT|BIOMETRIC_HARDWARE|BIOMETRIC_ENROLLMENT|BIOMETRIC_PROMPT|PRIVATE_READ|PRIVATE_FORMAT|IDENTITY_RECHECK|SIGNATURE)$/.exec(message);
      const diagnostic = allowed ? ' Diagnostic: ' + allowed[1] + '.' : '';
      if (alive.current) setLocalError('Approval did not finish.' + diagnostic + ' Cancel this setup and start again on your computer.');
      // Do not silently retry signing an uncertain request.
    } finally {
      if (alive.current) setSubmitting(false);
    }
  }
  let heading = 'Set up this phone?';
  let description = 'Allow this website to recognise your Keyless identity for future sign-ins.';
  if (props.stage === 'waitingForDesktop') {
    heading = 'Confirm on your computer';
    description = 'Your phone approval was sent. Finish the local confirmation on your computer to complete setup.';
  }
  if (expired && !complete) {
    heading = 'Setup expired';
    description = 'Create a fresh setup request on your computer. Your phone identity has not been deleted.';
  }
  if (changed) {
    heading = 'Setup request changed';
    description = 'Cancel and scan a fresh setup code so you can review the correct request.';
  }
  if (complete) {
    heading = 'Phone setup complete';
    description = 'The website has confirmed your enrollment. You can now use this phone to approve sign-ins.';
  }
  const problem = props.error || localError;
  return (
    <SafeAreaView style={styles.container}>
      <StatusBar style="dark" />
      <ScrollView contentContainerStyle={styles.content}>
        <View style={styles.icon}><Text style={styles.iconText}>K</Text></View>
        <Text style={styles.label}>PHONE SETUP</Text>
        <Text style={styles.heading} accessibilityRole="header">{heading}</Text>
        <Text style={styles.description}>{description}</Text>
        <View style={styles.card}>
          <Text style={styles.detailLabel}>Website</Text>
          <Text style={styles.value} selectable>{request.origin}</Text>
          <Text style={styles.detailLabel}>Application</Text>
          <Text style={styles.value}>{request.appName}</Text>
          <Text style={styles.detailLabel}>Computer</Text>
          <Text style={styles.value}>{request.computerName}</Text>
          <Text style={styles.deviceId} selectable>{request.desktopDeviceId}</Text>
        </View>
        {problem ? <Text style={styles.error} accessibilityRole="alert">{problem}</Text> : null}
        {!complete && !expired && !changed ? (
          <Text style={styles.description}>Only approve if you started this setup on the computer shown above.</Text>
        ) : null}
        {complete ? (
          <TouchableOpacity style={styles.button} onPress={props.onDone} accessibilityRole="button">
            <Text style={styles.buttonText}>Done</Text>
          </TouchableOpacity>
        ) : (
          <>
            {props.stage !== 'waitingForDesktop' ? (
              <TouchableOpacity style={[styles.button, (blocked || locked.current) && styles.disabled]} disabled={blocked || locked.current}
                onPress={approve} accessibilityRole="button" accessibilityState={{disabled: blocked || locked.current, busy: pending}}>
                {pending ? <ActivityIndicator color="#FFFFFF" /> : <Text style={styles.buttonText}>Approve phone setup</Text>}
              </TouchableOpacity>
            ) : !expired && !changed ? <ActivityIndicator style={styles.waiting} color="#111111" /> : null}
            <TouchableOpacity style={styles.cancel} accessibilityRole="button" onPress={() => props.onCancel(request.transactionId)}>
              <Text style={styles.cancelText}>Cancel setup</Text>
            </TouchableOpacity>
          </>
        )}
      </ScrollView>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: '#F7F7FA' },
  content: { padding: 28, paddingBottom: 40, flexGrow: 1 },
  icon: { width: 64, height: 64, borderRadius: 18, backgroundColor: '#111111', alignItems: 'center', justifyContent: 'center', marginTop: 16 },
  iconText: { color: '#FFFFFF', fontSize: 30, fontWeight: '700' },
  label: { marginTop: 28, color: '#66666F', fontSize: 12, letterSpacing: 1 },
  heading: { marginTop: 10, fontSize: 34, fontWeight: '700', color: '#111111' },
  description: { marginTop: 16, fontSize: 17, lineHeight: 25, color: '#66666F' },
  card: { marginTop: 24, padding: 20, borderRadius: 22, backgroundColor: '#FFFFFF', borderWidth: 1, borderColor: '#E2E2E8' },
  detailLabel: { marginTop: 12, fontSize: 13, color: '#66666F' },
  value: { marginTop: 5, fontSize: 18, color: '#111111', fontWeight: '600' },
  deviceId: { marginTop: 6, fontSize: 12, color: '#66666F' },
  error: { marginTop: 18, fontSize: 16, lineHeight: 23, color: '#B42318' },
  button: { marginTop: 28, minHeight: 58, padding: 16, borderRadius: 18, backgroundColor: '#111111', alignItems: 'center', justifyContent: 'center' },
  buttonText: { color: '#FFFFFF', fontSize: 17, fontWeight: '600' },
  disabled: { opacity: 0.45 },
  cancel: { padding: 18, alignItems: 'center' },
  cancelText: { fontSize: 17, color: '#55555D' },
  waiting: { marginTop: 28 },
});
