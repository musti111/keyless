import { useEffect, useState } from 'react';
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

import {
  AuthSession,
} from '../api/keyless';

type Props = {
  request: AuthSession;

  approving?: boolean;

  onApprove: () => void;

  onDeny: () => void;

  onBack: () => void;
};

export default function SignInRequestScreen({
  request,
  approving = false,
  onApprove,
  onDeny,
  onBack,
}: Props) {
  const [now, setNow] = useState(Date.now());
  useEffect(() => { const timer = setInterval(() => setNow(Date.now()), 1000); return () => clearInterval(timer); }, []);
  const expired = !Number.isFinite(request.expiresAt) || now >= request.expiresAt || request.status !== 'pending';
  const remaining = Math.max(0, Math.ceil((request.expiresAt - now) / 1000));
  const unavailable = approving || expired;
  const appInitial =
    request.appName
      .trim()
      .charAt(0)
      .toUpperCase() || 'K';

  const isWebRequest =
    Boolean(
      request.origin
    );

  return (
    <SafeAreaView
      style={styles.container}
    >
      <StatusBar style="dark" />

      <ScrollView contentContainerStyle={styles.content}>
        {/* BACK */}

        <TouchableOpacity
          style={styles.backButton}
          onPress={onBack}
          disabled={approving}
        >
          <Text style={styles.backText}>
            ← Back
          </Text>
        </TouchableOpacity>

        {/* MAIN */}

        <View style={styles.hero}>
          <View style={styles.appIcon}>
            <Text style={styles.appIconText}>
              {appInitial}
            </Text>
          </View>

          <Text style={styles.label}>
            SIGN-IN REQUEST
          </Text>

          <Text style={styles.title}>
            Sign in to {request.appName}?
          </Text>

          <Text style={styles.subtitle}>
            {isWebRequest
              ? `${request.appName} is asking Keyless to verify your identity for this website on this computer.`
              : `${request.appName} is asking Keyless to verify your identity on this computer.`}
          </Text>

          {/* REQUEST DETAILS */}

          <View style={styles.detailsCard}>
            <View style={styles.detailRow}>
              <View>
                <Text style={styles.detailLabel}>
                  Application
                </Text>

                <Text style={styles.detailValue}>
                  {request.appName}
                </Text>
              </View>
            </View>

            {isWebRequest ? (
              <>
                <View style={styles.divider} />

                <View style={styles.detailRow}>
                  <View style={styles.flex}>
                    <Text style={styles.detailLabel}>
                      Website
                    </Text>

                    <Text
                      style={styles.originValue}
                      selectable
                    >
                      {request.origin}
                    </Text>
                  </View>
                </View>
              </>
            ) : null}

            <View style={styles.divider} />

            <View style={styles.detailRow}>
              <View>
                <Text style={styles.detailLabel}>
                  Computer
                </Text>

                <Text style={styles.detailValue}>
                  {request.computerName}
                </Text>
              </View>
            </View>

            <View style={styles.divider} />

            <View style={styles.detailRow}>
              <View style={styles.flex}>
                <Text style={styles.detailLabel}>
                  Device ID
                </Text>

                <Text
                  style={styles.deviceId}
                  numberOfLines={1}
                >
                  {request.computerDeviceId}
                </Text>
              </View>
            </View>

            <View style={styles.divider} />

            <View style={styles.detailRow}>
              <View>
                <Text style={styles.detailLabel}>
                  Request status
                </Text>

                <View style={styles.pendingRow}>
                  <View style={styles.pendingDot} />

                  <Text style={styles.pendingText}>
                    {expired ? 'Request expired or closed' : approving ? 'Confirming approval…' : `Expires in ${remaining}s`}
                  </Text>
                </View>
              </View>
            </View>
          </View>

          {/* SECURITY NOTICE */}

          <View style={styles.securityCard}>
            <View style={styles.securityIcon}>
              <Text style={styles.securityIconText}>
                ✓
              </Text>
            </View>

            <View style={styles.securityContent}>
              <Text style={styles.securityTitle}>
                Verify before approving
              </Text>

              <Text style={styles.securityText}>
                {isWebRequest
                  ? `Only approve if you are currently trying to sign in to ${request.appName} at ${request.origin} on ${request.computerName}.`
                  : `Only approve this request if you are currently trying to sign in to ${request.appName} on ${request.computerName}.`}
              </Text>
            </View>
          </View>
        </View>

        {/* ACTIONS */}

        <View style={styles.actions}>
          <TouchableOpacity
            style={[
              styles.approveButton,

              unavailable &&
                styles.disabledButton,
            ]}
            accessibilityRole="button"
            accessibilityState={{ disabled: unavailable, busy: approving }}
            onPress={() => { if (!unavailable && Date.now() < request.expiresAt) onApprove(); }}
            disabled={unavailable}
          >
            {approving ? (
              <ActivityIndicator
                color="#FFFFFF"
              />
            ) : (
              <Text
                style={
                  styles.approveButtonText
                }
              >
                {expired ? 'Start a new sign-in on your computer' : 'Verify and approve'}
              </Text>
            )}
          </TouchableOpacity>

          <TouchableOpacity
            style={styles.denyButton}
            accessibilityRole="button"
            onPress={expired ? onBack : onDeny}
            disabled={approving}
          >
            <Text
              style={styles.denyButtonText}
            >
              {expired ? 'Back to sign-in requests' : 'Deny request'}
            </Text>
          </TouchableOpacity>

          <Text style={styles.footer}>
            Keyless will never ask you to
            share your fingerprint, face
            data, or private key.
          </Text>
        </View>
      </ScrollView>
    </SafeAreaView>
  );
}

const styles =
  StyleSheet.create({
    container: {
      flex: 1,
      backgroundColor: '#F7F7FA',
    },

    content: {
      flexGrow: 1,
      paddingHorizontal: 28,
      paddingTop: 30,
      paddingBottom: 28,
    },

    backButton: {
      alignSelf: 'flex-start',
    },

    backText: {
      color: '#44444C',
      fontSize: 16,
    },

    hero: {
      marginVertical: 24,
      justifyContent: 'center',
    },

    appIcon: {
      width: 70,
      height: 70,
      borderRadius: 22,
      backgroundColor: '#111111',
      alignItems: 'center',
      justifyContent: 'center',
      marginBottom: 24,
    },

    appIconText: {
      color: '#FFFFFF',
      fontSize: 28,
      fontWeight: '700',
    },

    label: {
      color: '#888892',
      fontSize: 11,
      fontWeight: '600',
      letterSpacing: 1,
    },

    title: {
      marginTop: 10,
      color: '#111111',
      fontSize: 38,
      lineHeight: 44,
      fontWeight: '700',
      letterSpacing: -1.1,
    },

    subtitle: {
      marginTop: 16,
      color: '#66666F',
      fontSize: 17,
      lineHeight: 25,
    },

    detailsCard: {
      marginTop: 26,
      padding: 20,
      borderRadius: 20,
      backgroundColor: '#FFFFFF',
      borderWidth: 1,
      borderColor: '#E2E2E7',
    },

    detailRow: {
      flexDirection: 'row',
      alignItems: 'center',
    },

    detailLabel: {
      color: '#9999A1',
      fontSize: 11,
    },

    detailValue: {
      marginTop: 5,
      color: '#111111',
      fontSize: 16,
      fontWeight: '600',
    },

    originValue: {
      marginTop: 5,
      color: '#111111',
      fontSize: 14,
      lineHeight: 20,
      fontWeight: '600',
    },

    deviceId: {
      marginTop: 5,
      color: '#55555D',
      fontSize: 12,
    },

    divider: {
      height: 1,
      backgroundColor: '#ECECF0',
      marginVertical: 15,
    },

    pendingRow: {
      marginTop: 6,
      flexDirection: 'row',
      alignItems: 'center',
      gap: 7,
    },

    pendingDot: {
      width: 7,
      height: 7,
      borderRadius: 4,
      backgroundColor: '#A16A00',
    },

    pendingText: {
      color: '#8A5B00',
      fontSize: 14,
      fontWeight: '500',
    },

    securityCard: {
      marginTop: 18,
      padding: 17,
      borderRadius: 18,
      backgroundColor: '#F0F0F3',
      flexDirection: 'row',
    },

    securityIcon: {
      width: 36,
      height: 36,
      borderRadius: 12,
      backgroundColor: '#E7F8ED',
      alignItems: 'center',
      justifyContent: 'center',
    },

    securityIconText: {
      color: '#169B45',
      fontSize: 16,
      fontWeight: '700',
    },

    securityContent: {
      flex: 1,
      marginLeft: 12,
    },

    securityTitle: {
      color: '#111111',
      fontSize: 14,
      fontWeight: '600',
    },

    securityText: {
      marginTop: 4,
      color: '#66666F',
      fontSize: 12,
      lineHeight: 18,
    },

    actions: {
      gap: 12,
    },

    approveButton: {
      minHeight: 58,
      padding: 14,
      borderRadius: 18,
      backgroundColor: '#111111',
      alignItems: 'center',
      justifyContent: 'center',
    },

    approveButtonText: {
      textAlign: 'center',
      color: '#FFFFFF',
      fontSize: 16,
      fontWeight: '600',
    },

    denyButton: {
      minHeight: 54,
      padding: 14,
      borderRadius: 17,
      backgroundColor: '#FFFFFF',
      borderWidth: 1,
      borderColor: '#DCDCE2',
      alignItems: 'center',
      justifyContent: 'center',
    },

    denyButtonText: {
      color: '#44444C',
      fontSize: 15,
      fontWeight: '600',
    },

    disabledButton: {
      opacity: 0.6,
    },

    footer: {
      marginTop: 4,
      paddingHorizontal: 14,
      color: '#9999A1',
      fontSize: 11,
      lineHeight: 17,
      textAlign: 'center',
    },

    flex: {
      flex: 1,
    },
  });
