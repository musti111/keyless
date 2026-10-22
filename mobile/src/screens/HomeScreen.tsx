import * as Crypto from 'expo-crypto';
import { toByteArray } from 'base64-js';
import { StatusBar } from 'expo-status-bar';
import { useEffect, useState } from 'react';

import {
  ActivityIndicator,
  Alert,
  SafeAreaView,
  ScrollView,
  StyleSheet,
  Text,
  TouchableOpacity,
  View,
} from 'react-native';

import {
  AuthSession,
  getPendingAuthRequests,
} from '../api/keyless';

import {
  getKeylessIdentity,
} from '../crypto/identity';

type Props = {
  onShowWelcome?: () => void;
  onVerifyComputerSetup?: () => void;
  onReviewPhoneSetup?: () => void;
  computerName?: string;
  computerDeviceId?: string;

  revokingComputer?: boolean;

  onConnectComputer: () => void;

  onReviewSignIn: (
    request: AuthSession
  ) => void;

  onRevokeComputer: (
    computerDeviceId: string
  ) => void;
};

export default function HomeScreen({
  computerName,
  computerDeviceId,
  revokingComputer = false,
  onConnectComputer,
  onVerifyComputerSetup,
  onReviewPhoneSetup,
  onShowWelcome,
  onReviewSignIn,
  onRevokeComputer,
}: Props) {
  const [computerDetails, setComputerDetails] = useState(false);
  function showSettings() {
    Alert.alert('Keyless settings', 'Manage your phone and account setup.', [
      ...(onReviewPhoneSetup ? [{text:'Phones & recovery',onPress:onReviewPhoneSetup}] : []),
      ...(onShowWelcome ? [{text:'Welcome screen',onPress:onShowWelcome}] : []),
      {text:'Phone details',onPress:()=>void showPhoneFingerprint()},
      {text:'Close',style:'cancel' as const},
    ]);
  }
  async function showPhoneFingerprint() {
    try {
      // Read only the public identity stored on this phone, never an API key.
      const identity = await getKeylessIdentity();
      const publicBytes = toByteArray(identity.publicKey);
      if (publicBytes.length !== 32) throw new Error('Invalid public identity');
      const digest = await Crypto.digest(Crypto.CryptoDigestAlgorithm.SHA256, new Uint8Array(publicBytes));
      const fingerprint = Array.from(new Uint8Array(digest),
        byte => byte.toString(16).padStart(2, '0')).join('');
      Alert.alert('Phone identity',
        'Credential ID:\n' + identity.credentialId +
        '\n\nPublic-key fingerprint (SHA-256):\n' +
        fingerprint.match(/.{1,8}/g)!.join(' ') +
        '\n\nThis identifies your public key. It does not reveal your private key.',
        [{text: 'OK'}, ...(onVerifyComputerSetup ? [{text: 'Computer setup trust', onPress: onVerifyComputerSetup}] : []),
          ...(onReviewPhoneSetup ? [{text:'Review phone setup',onPress:onReviewPhoneSetup}] : [])]);
    } catch {
      Alert.alert('Identity unavailable', 'Could not read this phone’s public identity.');
    }
  }

  const hasComputer =
    Boolean(
      computerName &&
      computerDeviceId
    );

  const [
    pendingAuth,
    setPendingAuth,
  ] =
    useState<AuthSession | null>(
      null
    );

  const [
    checkingRequests,
    setCheckingRequests,
  ] =
    useState(true);

  const [requestError, setRequestError] = useState(false);

  // --------------------------------------------------
  // CHECK FOR PENDING SIGN-IN REQUESTS
  // --------------------------------------------------

  useEffect(() => {
    let active = true;
    let inFlight = false;

    async function checkPendingRequests() {
      if (inFlight) return;
      inFlight = true;
      try {
        const identity =
          await getKeylessIdentity();

        if (!identity) {
          if (active) {
            setPendingAuth(null);
            setCheckingRequests(
              false
            );
          }

          return;
        }

        const requests =
          await getPendingAuthRequests(
            identity.credentialId
          );

        if (!active) {
          return;
        }

        const latestRequest =
          requests.find(item => item.status === 'pending' && item.expiresAt > Date.now()) ?? null;

        setRequestError(false);

        setPendingAuth(
          latestRequest
        );
      } catch (error) {
        if (active) {
          setPendingAuth(null);
          setRequestError(true);
        }
      } finally {
        inFlight = false;
        if (active) {
          setCheckingRequests(
            false
          );
        }
      }
    }

    checkPendingRequests();

    const interval =
      setInterval(
        checkPendingRequests,
        3000
      );

    return () => {
      active = false;

      clearInterval(
        interval
      );
    };
  }, []);

  return (
    <SafeAreaView
      style={styles.container}
    >
      <StatusBar style="dark" />

      <ScrollView
        contentContainerStyle={styles.content}
      >
        {/* HEADER */}

        <View
          style={styles.header}
        >
          <View>
            <Text
              style={styles.brand}
            >
              Keyless
            </Text>

            <Text
              style={
                styles.headerSubtitle
              }
            >
              Approve sign-ins from your phone
            </Text>
          </View>

          <TouchableOpacity
            style={
              styles.profileButton
            }
            onPress={showSettings}
            accessibilityLabel="Open Keyless settings" accessibilityRole="button"
          >
            <Text
              style={
                styles.profileText
              }
            >
              •••
            </Text>
          </TouchableOpacity>
        </View>

        {/* IDENTITY */}

        <View
          style={styles.identityCard}
        >
          <View
            style={
              styles.identityIcon
            }
          >
            <Text
              style={
                styles.identityIconText
              }
            >
              K
            </Text>
          </View>

          <View
            style={
              styles.identityText
            }
          >
            <Text
              style={
                styles.identityLabel
              }
            >
              KEYLESS IDENTITY
            </Text>

            <Text
              style={
                styles.identityTitle
              }
            >
              Your key stays here
            </Text>

            <Text
              style={
                styles.identitySubtitle
              }
            >
              Review each sign-in before you approve.
            </Text>
          </View>

          <View
            style={
              styles.statusBadge
            }
          >
            <View
              style={
                styles.statusDot
              }
            />

            <Text
              style={
                styles.statusText
              }
            >
              Saved
            </Text>
          </View>
        </View>

        {/* SIGN-IN REQUESTS */}

        <View
          style={
            styles.sectionHeader
          }
        >
          <Text
            style={
              styles.sectionTitle
            }
          >
            Sign-in requests
          </Text>

          <Text
            style={
              styles.sectionSubtitle
            }
          >
            Requests waiting for your
            approval.
          </Text>
        </View>

        {checkingRequests &&
        !pendingAuth ? (
          <View
            style={
              styles.requestLoadingCard
            }
          >
            <ActivityIndicator
              size="small"
              color="#111111"
            />

            <Text
              style={
                styles.requestLoadingText
              }
            >
              Checking for requests...
            </Text>
          </View>
        ) : requestError ? (
          <View style={styles.noRequestCard} accessibilityLiveRegion="polite">
            <View style={styles.noRequestContent}>
              <Text style={styles.noRequestTitle}>Couldn’t check for sign-ins</Text>
              <Text style={styles.noRequestText}>Keep Keyless running on your computer and connect this phone to the same Wi-Fi. We’ll check again automatically.</Text>
            </View>
          </View>
        ) : pendingAuth ? (
          <View
            style={
              styles.requestCard
            }
          >
            <View
              style={
                styles.requestTop
              }
            >
              <View
                style={
                  styles.appIcon
                }
              >
                <Text
                  style={
                    styles.appIconText
                  }
                >
                  D
                </Text>
              </View>

              <View
                style={
                  styles.requestInfo
                }
              >
                <Text
                  style={
                    styles.requestLabel
                  }
                >
                  SIGN-IN REQUEST
                </Text>

                <Text
                  style={
                    styles.requestApp
                  }
                >
                  {
                    pendingAuth.appName
                  }
                </Text>

                <Text
                  style={
                    styles.requestComputer
                  }
                >
                  from{' '}
                  {
                    pendingAuth.computerName
                  }
                </Text>
              </View>

              <View
                style={
                  styles.pendingBadge
                }
              >
                <View
                  style={
                    styles.pendingDot
                  }
                />

                <Text
                  style={
                    styles.pendingBadgeText
                  }
                >
                  Pending
                </Text>
              </View>
            </View>

            <View
              style={
                styles.requestDivider
              }
            />

            <Text
              style={
                styles.requestDescription
              }
            >
              {
                pendingAuth.appName
              }{' '}
              is requesting permission
              to sign you in using
              Keyless.
            </Text>

            <TouchableOpacity
              style={
                styles.reviewButton
              }
              onPress={() =>
                onReviewSignIn(
                  pendingAuth
                )
              }
            >
              <Text
                style={
                  styles.reviewButtonText
                }
              >
                Review sign-in
              </Text>
            </TouchableOpacity>
          </View>
        ) : (
          <View
            style={
              styles.noRequestCard
            }
          >
            <View
              style={
                styles.noRequestIcon
              }
            >
              <Text
                style={
                  styles.noRequestIconText
                }
              >
                ✓
              </Text>
            </View>

            <View
              style={
                styles.noRequestContent
              }
            >
              <Text
                style={
                  styles.noRequestTitle
                }
              >
                No pending requests
              </Text>

              <Text
                style={
                  styles.noRequestText
                }
              >
                Start a sign-in on your computer. Return here to review the website and approve it.
              </Text>
            </View>
          </View>
        )}

        {/* TRUSTED COMPUTERS */}

        <View
          style={
            styles.computerSection
          }
        >
          <Text
            style={
              styles.sectionTitle
            }
          >
            Your computers
          </Text>

          <Text
            style={
              styles.sectionSubtitle
            }
          >
            Manage the computers you’ve paired.
          </Text>
        </View>

        {hasComputer ? (
          <View
            style={
              styles.computerCard
            }
          >
            <View
              style={
                styles.computerTop
              }
            >
              <View
                style={
                  styles.computerIcon
                }
              >
                <Text
                  style={
                    styles.computerIconText
                  }
                >
                  PC
                </Text>
              </View>

              <View
                style={
                  styles.computerInfo
                }
              >
                <Text
                  style={
                    styles.computerName
                  }
                >
                  {computerName}
                </Text>

                <Text
                  style={
                    styles.connectedText
                  }
                >
                  Paired with this phone
                </Text>
              </View>

              <View
                style={
                  styles.connectedBadge
                }
              >
                <Text
                  style={
                    styles.connectedBadgeText
                  }
                >
                  ✓
                </Text>
              </View>
            </View>

            <View
              style={styles.divider}
            />

            <TouchableOpacity accessibilityRole="button" accessibilityState={{expanded:computerDetails}} onPress={()=>setComputerDetails(!computerDetails)} style={{paddingVertical:12}}><Text style={{fontSize:15,color:'#44444C'}}>{computerDetails?'Hide computer details':'Manage computer ›'}</Text></TouchableOpacity>
            {computerDetails ? <>
            <Text
              style={
                styles.deviceLabel
              }
            >
              Device ID
            </Text>

            <Text
              style={styles.deviceId}
              numberOfLines={1}
            >
              {computerDeviceId}
            </Text>

            <TouchableOpacity
              style={[
                styles.revokeButton,

                revokingComputer &&
                  styles.revokeButtonDisabled,
              ]}
              onPress={() => {
                if (
                  computerDeviceId
                ) {
                  onRevokeComputer(
                    computerDeviceId
                  );
                }
              }}
              disabled={
                revokingComputer
              }
            >
              {revokingComputer ? (
                <ActivityIndicator
                  size="small"
                  color="#B42318"
                />
              ) : (
                <Text
                  style={
                    styles.revokeButtonText
                  }
                >
                  Remove computer access
                </Text>
              )}
            </TouchableOpacity>
            </> : null}
          </View>
        ) : (
          <View
            style={styles.emptyCard}
          >
            <View
              style={
                styles.emptyIcon
              }
            >
              <Text
                style={
                  styles.emptyIconText
                }
              >
                PC
              </Text>
            </View>

            <Text
              style={
                styles.emptyTitle
              }
            >
              No computers connected
            </Text>

            <Text
              style={
                styles.emptyText
              }
            >
              Connect a computer to
              start signing in with
              Keyless.
            </Text>
          </View>
        )}

        <View
          style={styles.spacer}
        />

        {/* ADD COMPUTER */}

        <TouchableOpacity
          style={
            styles.connectButton
          }
          onPress={
            onConnectComputer
          }
        >
          <View
            style={
              styles.connectButtonIcon
            }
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
            style={
              styles.connectButtonContent
            }
          >
            <Text
              style={
                styles.connectButtonTitle
              }
            >
              Connect a computer
            </Text>

            <Text
              style={
                styles.connectButtonSubtitle
              }
            >
              Scan a Keyless pairing
              code
            </Text>
          </View>

          <Text
            style={styles.arrow}
          >
            ›
          </Text>
        </TouchableOpacity>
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
      paddingHorizontal: 24,
      paddingTop: 24,
      paddingBottom: 24,
    },

    header: {
      flexDirection: 'row',
      alignItems: 'center',
      justifyContent:
        'space-between',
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
      marginTop: 24,
      padding: 18,
      borderRadius: 22,
      backgroundColor: '#111111',
      flexDirection: 'row',
      alignItems: 'center',
    },

    identityIcon: {
      width: 46,
      height: 46,
      borderRadius: 15,
      backgroundColor: '#FFFFFF',
      alignItems: 'center',
      justifyContent: 'center',
    },

    identityIconText: {
      color: '#111111',
      fontSize: 20,
      fontWeight: '700',
    },

    identityText: {
      flex: 1,
      marginLeft: 14,
    },

    identityLabel: {
      color: '#AFAFB7',
      fontSize: 9,
      fontWeight: '600',
      letterSpacing: 1,
    },

    identityTitle: {
      marginTop: 4,
      color: '#FFFFFF',
      fontSize: 16,
      fontWeight: '600',
    },

    identitySubtitle: {
      marginTop: 3,
      color: '#BDBDC5',
      fontSize: 11,
    },

    statusBadge: {
      paddingHorizontal: 9,
      paddingVertical: 6,
      borderRadius: 20,
      backgroundColor: '#242426',
      flexDirection: 'row',
      alignItems: 'center',
      gap: 5,
    },

    statusDot: {
      width: 7,
      height: 7,
      borderRadius: 4,
      backgroundColor: '#50D17C',
    },

    statusText: {
      color: '#FFFFFF',
      fontSize: 10,
      fontWeight: '500',
    },

    sectionHeader: {
      marginTop: 27,
    },

    computerSection: {
      marginTop: 26,
    },

    sectionTitle: {
      color: '#111111',
      fontSize: 20,
      fontWeight: '700',
      letterSpacing: -0.4,
    },

    sectionSubtitle: {
      marginTop: 4,
      color: '#777780',
      fontSize: 13,
    },

    requestLoadingCard: {
      marginTop: 14,
      minHeight: 72,
      borderRadius: 18,
      borderWidth: 1,
      borderColor: '#E2E2E7',
      backgroundColor: '#FFFFFF',
      flexDirection: 'row',
      alignItems: 'center',
      justifyContent: 'center',
      gap: 10,
    },

    requestLoadingText: {
      color: '#777780',
      fontSize: 13,
    },

    requestCard: {
      marginTop: 14,
      padding: 17,
      borderRadius: 20,
      backgroundColor: '#FFFFFF',
      borderWidth: 1,
      borderColor: '#DCDCE2',
    },

    requestTop: {
      flexDirection: 'row',
      alignItems: 'center',
    },

    appIcon: {
      width: 48,
      height: 48,
      borderRadius: 15,
      backgroundColor: '#111111',
      alignItems: 'center',
      justifyContent: 'center',
    },

    appIconText: {
      color: '#FFFFFF',
      fontSize: 19,
      fontWeight: '700',
    },

    requestInfo: {
      flex: 1,
      marginLeft: 13,
    },

    requestLabel: {
      color: '#9999A1',
      fontSize: 9,
      fontWeight: '600',
      letterSpacing: 0.8,
    },

    requestApp: {
      marginTop: 3,
      color: '#111111',
      fontSize: 17,
      fontWeight: '700',
    },

    requestComputer: {
      marginTop: 2,
      color: '#777780',
      fontSize: 12,
    },

    pendingBadge: {
      paddingHorizontal: 9,
      paddingVertical: 6,
      borderRadius: 18,
      backgroundColor: '#FFF4D8',
      flexDirection: 'row',
      alignItems: 'center',
      gap: 5,
    },

    pendingDot: {
      width: 6,
      height: 6,
      borderRadius: 3,
      backgroundColor: '#A16A00',
    },

    pendingBadgeText: {
      color: '#8A5B00',
      fontSize: 10,
      fontWeight: '600',
    },

    requestDivider: {
      height: 1,
      backgroundColor: '#ECECF0',
      marginVertical: 14,
    },

    requestDescription: {
      color: '#66666F',
      fontSize: 13,
      lineHeight: 19,
    },

    reviewButton: {
      marginTop: 14,
      height: 46,
      borderRadius: 14,
      backgroundColor: '#111111',
      alignItems: 'center',
      justifyContent: 'center',
    },

    reviewButtonText: {
      color: '#FFFFFF',
      fontSize: 14,
      fontWeight: '600',
    },

    noRequestCard: {
      marginTop: 14,
      minHeight: 72,
      paddingHorizontal: 16,
      borderRadius: 18,
      borderWidth: 1,
      borderColor: '#E2E2E7',
      backgroundColor: '#FFFFFF',
      flexDirection: 'row',
      alignItems: 'center',
    },

    noRequestIcon: {
      width: 38,
      height: 38,
      borderRadius: 13,
      backgroundColor: '#E7F8ED',
      alignItems: 'center',
      justifyContent: 'center',
    },

    noRequestIconText: {
      color: '#169B45',
      fontSize: 16,
      fontWeight: '700',
    },

    noRequestContent: {
      marginLeft: 12,
    },

    noRequestTitle: {
      color: '#111111',
      fontSize: 14,
      fontWeight: '600',
    },

    noRequestText: {
      marginTop: 3,
      color: '#888892',
      fontSize: 12,
    },

    computerCard: {
      marginTop: 14,
      padding: 16,
      borderRadius: 18,
      borderWidth: 1,
      borderColor: '#E2E2E7',
      backgroundColor: '#FFFFFF',
    },

    computerTop: {
      flexDirection: 'row',
      alignItems: 'center',
    },

    computerIcon: {
      width: 44,
      height: 44,
      borderRadius: 14,
      backgroundColor: '#111111',
      alignItems: 'center',
      justifyContent: 'center',
    },

    computerIconText: {
      color: '#FFFFFF',
      fontSize: 13,
      fontWeight: '700',
    },

    computerInfo: {
      flex: 1,
      marginLeft: 12,
    },

    computerName: {
      color: '#111111',
      fontSize: 16,
      fontWeight: '600',
    },

    connectedText: {
      marginTop: 3,
      color: '#777780',
      fontSize: 12,
    },

    connectedBadge: {
      width: 28,
      height: 28,
      borderRadius: 14,
      backgroundColor: '#E7F8ED',
      alignItems: 'center',
      justifyContent: 'center',
    },

    connectedBadgeText: {
      color: '#169B45',
      fontSize: 14,
      fontWeight: '700',
    },

    divider: {
      height: 1,
      marginVertical: 13,
      backgroundColor: '#ECECF0',
    },

    deviceLabel: {
      color: '#9999A1',
      fontSize: 10,
    },

    deviceId: {
      marginTop: 4,
      color: '#55555D',
      fontSize: 11,
    },

    revokeButton: {
      marginTop: 14,
      height: 44,
      borderRadius: 13,
      borderWidth: 1,
      borderColor: '#F0B7B2',
      backgroundColor: '#FFF7F6',
      alignItems: 'center',
      justifyContent: 'center',
    },

    revokeButtonDisabled: {
      opacity: 0.55,
    },

    revokeButtonText: {
      color: '#B42318',
      fontSize: 13,
      fontWeight: '600',
    },

    emptyCard: {
      marginTop: 14,
      padding: 20,
      borderRadius: 18,
      borderWidth: 1,
      borderColor: '#E2E2E7',
      backgroundColor: '#FFFFFF',
      alignItems: 'center',
    },

    emptyIcon: {
      width: 46,
      height: 46,
      borderRadius: 15,
      backgroundColor: '#EEEEF2',
      alignItems: 'center',
      justifyContent: 'center',
    },

    emptyIconText: {
      color: '#55555D',
      fontSize: 13,
      fontWeight: '700',
    },

    emptyTitle: {
      marginTop: 12,
      color: '#111111',
      fontSize: 15,
      fontWeight: '600',
    },

    emptyText: {
      marginTop: 5,
      color: '#777780',
      fontSize: 12,
      textAlign: 'center',
    },

    spacer: {
      flex: 1,
      minHeight: 16,
    },

    connectButton: {
      minHeight: 66,
      paddingHorizontal: 15,
      borderRadius: 17,
      backgroundColor: '#FFFFFF',
      borderWidth: 1,
      borderColor: '#E2E2E7',
      flexDirection: 'row',
      alignItems: 'center',
    },

    connectButtonIcon: {
      width: 38,
      height: 38,
      borderRadius: 12,
      backgroundColor: '#111111',
      alignItems: 'center',
      justifyContent: 'center',
    },

    connectButtonIconText: {
      color: '#FFFFFF',
      fontSize: 21,
    },

    connectButtonContent: {
      flex: 1,
      marginLeft: 12,
    },

    connectButtonTitle: {
      color: '#111111',
      fontSize: 14,
      fontWeight: '600',
    },

    connectButtonSubtitle: {
      marginTop: 2,
      color: '#888892',
      fontSize: 11,
    },

    arrow: {
      color: '#55555D',
      fontSize: 25,
      fontWeight: '300',
    },
  });
