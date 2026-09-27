// Isolated prototype: requires independently provisioned pins and a verified transport.
import React, { useEffect, useState } from 'react';
import { ActivityIndicator, Pressable, ScrollView, StyleSheet, Text, View } from 'react-native';
import { ExpectedAuthority } from './authority-envelope';
import { Operation, prepareReview } from './authority-review';
import { Exchange, submitConfirmed } from './authority-completion';

type Review = Awaited<ReturnType<typeof prepareReview>>;
type Props = { operation: Operation; encoded: string; expected: ExpectedAuthority; onClose: () => void;
  authorityPublicKey: string; exchange: Exchange };

export default function AuthorityReviewScreen(props: Props) {
  // A request change remounts the flow, cancelling pending approvals and hiding old details.
  return <ReviewFlow key={JSON.stringify([props.operation, props.encoded, props.expected.audience, props.expected.scope, props.authorityPublicKey])} {...props} />;
}
function ReviewFlow({ operation, encoded, expected, authorityPublicKey, exchange, onClose }: Props) {
  const [review, setReview] = useState<Review>();
  const [phase, setPhase] = useState<'checking'|'ready'|'approving'|'sending'|'done'|'failed'>('checking');
  const [confirmed, setConfirmed] = useState(false);
  const alive = React.useRef(true), started = React.useRef(false);
  const active = React.useRef<Review | undefined>(undefined);
  useEffect(() => {
    alive.current = true;
    let cancelled = false;
    prepareReview(operation, encoded, expected).then(value => {
      if (cancelled) { value.cancel(); return; }
      active.current = value; setReview(value); setPhase('ready');
    }).catch(() => { if (!cancelled) setPhase('failed'); });
    return () => { cancelled = true; alive.current = false; active.current?.cancel(); };
  }, []);
  useEffect(() => {
    if (!review || phase !== 'ready') return;
    const expire = () => { if (Date.now() >= review.expiresAt) { review.cancel(); setPhase('failed'); } };
    expire(); const timer = setInterval(expire, 500); return () => clearInterval(timer);
  }, [review, phase]);
  function close() { alive.current = false; active.current?.cancel(); onClose(); }
  async function approve() {
    if (!review || !confirmed || started.current || phase !== 'ready') return;
    started.current = true; setPhase('approving');
    try {
      const response = await review.approve();
      if (!alive.current) return;
      if (Date.now() >= review.expiresAt) throw Error('Expired');
      setPhase('sending'); await submitConfirmed(response, review.completion, authorityPublicKey, exchange);
      if (alive.current) setPhase('done');
    } catch { if (alive.current) setPhase('failed'); }
  }
  const busy = phase === 'checking' || phase === 'approving' || phase === 'sending';
  return <ScrollView contentContainerStyle={styles.page}>
    <Text style={styles.notice}>Keyless test setup</Text>
    <Text accessibilityRole="header" style={styles.title}>{phase === 'done' ? 'Setup confirmed' : phase === 'failed' ? 'Setup did not finish' : review?.title ?? 'Checking request'}</Text>
    {phase === 'failed' ? <Text accessibilityRole="alert" style={styles.body}>Return to your computer and check the result before starting again. No further approval will be sent from this screen.</Text>
      : phase === 'done' ? <Text style={styles.body}>The service confirmed this change. You can return to your computer.</Text>
      : <>
        {review && <><Text style={styles.body}>{review.explanation}</Text><View style={styles.card}>{review.fields.map(field => <View key={field.label} style={styles.field}><Text style={styles.label}>{field.label}</Text><Text selectable style={styles.value}>{field.value}</Text></View>)}</View></>}
        {phase === 'ready' && <><Pressable accessibilityRole="checkbox" accessibilityState={{ checked: confirmed }} onPress={() => setConfirmed(!confirmed)} style={styles.check}><Text style={styles.body}>{confirmed ? '☑' : '☐'} I started this setup and checked these details.</Text></Pressable><Pressable accessibilityRole="button" accessibilityState={{ disabled: !confirmed }} disabled={!confirmed} onPress={approve} style={[styles.button, !confirmed && styles.disabled]}><Text style={styles.buttonText}>Approve with biometrics</Text></Pressable></>}
        {busy && <View accessibilityLiveRegion="polite"><ActivityIndicator/><Text style={styles.body}>{phase === 'sending' ? 'Waiting for confirmation…' : phase === 'approving' ? 'Confirm on this phone…' : 'Verifying your computer…'}</Text></View>}
      </>}
    <Pressable accessibilityRole="button" onPress={close} style={styles.check}><Text style={styles.body}>{phase === 'ready' || phase === 'checking' || phase === 'approving' ? 'Cancel setup' : 'Close'}</Text></Pressable>
  </ScrollView>;
}
const styles = StyleSheet.create({ page: { padding: 28, paddingTop: 64, paddingBottom: 48, flexGrow: 1, backgroundColor: '#f6f6f8' }, notice: { fontSize: 16, color: '#555', marginBottom: 16 }, title: { fontSize: 32, fontWeight: '700', marginBottom: 24, color: '#111' }, body: { fontSize: 19, lineHeight: 29, color: '#333' }, card: { backgroundColor: '#fff', borderRadius: 24, padding: 24, marginVertical: 24 }, field: { marginBottom: 20 }, label: { fontSize: 16, color: '#555', marginBottom: 8 }, value: { fontSize: 20, color: '#111' }, check: { paddingVertical: 20, minHeight: 48 }, button: { backgroundColor: '#111', borderRadius: 20, padding: 22, alignItems: 'center' }, disabled: { opacity: 0.4 }, buttonText: { color: '#fff', fontSize: 19, fontWeight: '600' } });
