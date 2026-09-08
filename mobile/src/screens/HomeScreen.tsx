import { StatusBar } from 'expo-status-bar';

import {
  SafeAreaView,
  StyleSheet,
  Text,
  TouchableOpacity,
  View,
} from 'react-native';

type Props = {
  computerName?: string;
  computerDeviceId?: string;
  onConnectComputer: () => void;
};

export default function HomeScreen({
  computerName,
  computerDeviceId,
  onConnectComputer,
}: Props) {
  const hasComputer =
    Boolean(computerName && computerDeviceId);

  return (
    <SafeAreaView style={styles.container}>
      <StatusBar style="dark" />

      <View style={styles.content}>
        {/* Header */}
        <View style={styles.header}>
          <View>
            <Text style={styles.brand}>
              Keyless
            </Text>

            <Text style={styles.headerSubtitle}>
              Your secure identity
            </Text>
          </View>

          <TouchableOpacity
            style={styles.profileButton}
            onPress={() => {
              // Settings/profile comes later.
            }}
          >
            <Text style={styles.profileText}>
              M
            </Text>
          </TouchableOpacity>
        </View>

        {/* Identity card */}
        <View style={styles.identityCard}>
          <View style={styles.identityIcon}>
            <Text style={styles.identityIconText}>
              K
            </Text>
          </View>

          <View style={styles.identityText}>
            <Text style={styles.identityLabel}>
              KEYLESS IDENTITY
            </Text>

            <Text style={styles.identityTitle}>
              Ready to sign in
            </Text>

            <Text style={styles.identitySubtitle}>
              Your credential is protected on
              this phone.
            </Text>
          </View>

          <View style={styles.statusBadge}>
            <View style={styles.statusDot} />

            <Text style={styles.statusText}>
              Active
            </Text>
          </View>
        </View>

        {/* Trusted computers */}
        <View style={styles.sectionHeader}>
          <Text style={styles.sectionTitle}>
            Trusted computers
          </Text>

          <Text style={styles.sectionSubtitle}>
            Computers connected to your
            Keyless identity.
          </Text>
        </View>

        {hasComputer ? (
          <View style={styles.computerCard}>
            <View style={styles.computerTop}>
              <View style={styles.computerIcon}>
                <Text style={styles.computerIconText}>
                  PC
                </Text>
              </View>

              <View style={styles.computerInfo}>
                <Text style={styles.computerName}>
                  {computerName}
                </Text>

                <Text style={styles.connectedText}>
                  Connected
                </Text>
              </View>

              <View style={styles.connectedBadge}>
                <Text
                  style={
                    styles.connectedBadgeText
                  }
                >
                  ✓
                </Text>
              </View>
            </View>

            <View style={styles.divider} />

            <Text style={styles.deviceLabel}>
              Device ID
            </Text>

            <Text
              style={styles.deviceId}
              numberOfLines={1}
            >
              {computerDeviceId}
            </Text>
          </View>
        ) : (
          <View style={styles.emptyCard}>
            <View style={styles.emptyIcon}>
              <Text style={styles.emptyIconText}>
                PC
              </Text>
            </View>

            <Text style={styles.emptyTitle}>
              No computers connected
            </Text>

            <Text style={styles.emptyText}>
              Connect a computer to start
              signing in with Keyless.
            </Text>
          </View>
        )}

        <View style={styles.spacer} />

        {/* Add another computer */}
        <TouchableOpacity
          style={styles.connectButton}
          onPress={onConnectComputer}
        >
          <View
            style={styles.connectButtonIcon}
          >
            <Text
              style={
                styles.connectButtonIconText
              }
            >
              +
            </Text>
          </View>

          <View
            style={styles.connectButtonContent}
          >
            <Text
              style={styles.connectButtonTitle}
            >
              Connect a computer
            </Text>

            <Text
              style={
                styles.connectButtonSubtitle
              }
            >
              Scan a Keyless pairing code
            </Text>
          </View>

          <Text style={styles.arrow}>
            ›
          </Text>
        </TouchableOpacity>

        <Text style={styles.footerText}>
          Sign-in requests will appear here
          once we add DemoApp authentication.
        </Text>
      </View>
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
      flex: 1,
      paddingHorizontal: 24,
      paddingTop: 24,
      paddingBottom: 28,
    },

    header: {
      flexDirection: 'row',
      alignItems: 'center',
      justifyContent: 'space-between',
    },

    brand: {
      color: '#111111',
      fontSize: 28,
      fontWeight: '700',
      letterSpacing: -0.8,
    },

    headerSubtitle: {
      marginTop: 3,
      color: '#777780',
      fontSize: 14,
    },

    profileButton: {
      width: 44,
      height: 44,
      borderRadius: 15,
      backgroundColor: '#111111',
      alignItems: 'center',
      justifyContent: 'center',
    },

    profileText: {
      color: '#FFFFFF',
      fontSize: 16,
      fontWeight: '700',
    },

    identityCard: {
      marginTop: 30,
      padding: 20,
      borderRadius: 22,
      backgroundColor: '#111111',
      flexDirection: 'row',
      alignItems: 'center',
    },

    identityIcon: {
      width: 48,
      height: 48,
      borderRadius: 15,
      backgroundColor: '#FFFFFF',
      alignItems: 'center',
      justifyContent: 'center',
    },

    identityIconText: {
      color: '#111111',
      fontSize: 21,
      fontWeight: '700',
    },

    identityText: {
      flex: 1,
      marginLeft: 15,
    },

    identityLabel: {
      color: '#AFAFB7',
      fontSize: 10,
      fontWeight: '600',
      letterSpacing: 1,
    },

    identityTitle: {
      marginTop: 4,
      color: '#FFFFFF',
      fontSize: 17,
      fontWeight: '600',
    },

    identitySubtitle: {
      marginTop: 4,
      color: '#BDBDC5',
      fontSize: 12,
      lineHeight: 17,
    },

    statusBadge: {
      paddingHorizontal: 10,
      paddingVertical: 7,
      borderRadius: 20,
      backgroundColor: '#242426',
      flexDirection: 'row',
      alignItems: 'center',
      gap: 6,
    },

    statusDot: {
      width: 7,
      height: 7,
      borderRadius: 4,
      backgroundColor: '#50D17C',
    },

    statusText: {
      color: '#FFFFFF',
      fontSize: 11,
      fontWeight: '500',
    },

    sectionHeader: {
      marginTop: 34,
    },

    sectionTitle: {
      color: '#111111',
      fontSize: 22,
      fontWeight: '700',
      letterSpacing: -0.4,
    },

    sectionSubtitle: {
      marginTop: 5,
      color: '#777780',
      fontSize: 14,
      lineHeight: 20,
    },

    computerCard: {
      marginTop: 18,
      padding: 19,
      borderRadius: 20,
      borderWidth: 1,
      borderColor: '#E2E2E7',
      backgroundColor: '#FFFFFF',
    },

    computerTop: {
      flexDirection: 'row',
      alignItems: 'center',
    },

    computerIcon: {
      width: 50,
      height: 50,
      borderRadius: 16,
      backgroundColor: '#111111',
      alignItems: 'center',
      justifyContent: 'center',
    },

    computerIconText: {
      color: '#FFFFFF',
      fontSize: 14,
      fontWeight: '700',
    },

    computerInfo: {
      flex: 1,
      marginLeft: 14,
    },

    computerName: {
      color: '#111111',
      fontSize: 17,
      fontWeight: '600',
    },

    connectedText: {
      marginTop: 3,
      color: '#777780',
      fontSize: 13,
    },

    connectedBadge: {
      width: 30,
      height: 30,
      borderRadius: 15,
      backgroundColor: '#E7F8ED',
      alignItems: 'center',
      justifyContent: 'center',
    },

    connectedBadgeText: {
      color: '#169B45',
      fontSize: 15,
      fontWeight: '700',
    },

    divider: {
      height: 1,
      marginVertical: 16,
      backgroundColor: '#ECECF0',
    },

    deviceLabel: {
      color: '#9999A1',
      fontSize: 11,
    },

    deviceId: {
      marginTop: 5,
      color: '#55555D',
      fontSize: 12,
    },

    emptyCard: {
      marginTop: 18,
      padding: 25,
      borderRadius: 20,
      borderWidth: 1,
      borderColor: '#E2E2E7',
      backgroundColor: '#FFFFFF',
      alignItems: 'center',
    },

    emptyIcon: {
      width: 50,
      height: 50,
      borderRadius: 16,
      backgroundColor: '#EEEEF2',
      alignItems: 'center',
      justifyContent: 'center',
    },

    emptyIconText: {
      color: '#55555D',
      fontSize: 14,
      fontWeight: '700',
    },

    emptyTitle: {
      marginTop: 14,
      color: '#111111',
      fontSize: 16,
      fontWeight: '600',
    },

    emptyText: {
      marginTop: 6,
      color: '#777780',
      fontSize: 13,
      lineHeight: 19,
      textAlign: 'center',
    },

    spacer: {
      flex: 1,
    },

    connectButton: {
      minHeight: 72,
      paddingHorizontal: 16,
      borderRadius: 18,
      backgroundColor: '#FFFFFF',
      borderWidth: 1,
      borderColor: '#E2E2E7',
      flexDirection: 'row',
      alignItems: 'center',
    },

    connectButtonIcon: {
      width: 40,
      height: 40,
      borderRadius: 13,
      backgroundColor: '#111111',
      alignItems: 'center',
      justifyContent: 'center',
    },

    connectButtonIconText: {
      color: '#FFFFFF',
      fontSize: 23,
      fontWeight: '400',
    },

    connectButtonContent: {
      flex: 1,
      marginLeft: 13,
    },

    connectButtonTitle: {
      color: '#111111',
      fontSize: 15,
      fontWeight: '600',
    },

    connectButtonSubtitle: {
      marginTop: 3,
      color: '#888892',
      fontSize: 12,
    },

    arrow: {
      color: '#55555D',
      fontSize: 27,
      fontWeight: '300',
    },

    footerText: {
      marginTop: 18,
      paddingHorizontal: 10,
      color: '#9999A1',
      fontSize: 12,
      lineHeight: 18,
      textAlign: 'center',
    },
  });