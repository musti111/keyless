import WelcomeScreen from './src/screens/WelcomeScreen';
import { StatusBar } from 'expo-status-bar';
import { useEffect, useState } from 'react';

import {
  ActivityIndicator,
  Alert,
  SafeAreaView,
  StyleSheet,
  Text,
  TextInput,
  TouchableOpacity,
  View,
} from 'react-native';

import * as LocalAuthentication from 'expo-local-authentication';

import {
  createKeylessIdentity,
  getKeylessIdentity,
  hasKeylessIdentity,
  signAuthContext,
  signAuthDenyContext,
  signComputerRevocationContext,
  signPairingContext,
} from './src/crypto/identity';

import {
  approveAuthRequest,
  approvePairing,
  denyAuthRequest,
  AuthSession,
  getAuthSession,
  getPairingSession,
  getTrustedComputers,
  PairingSession,
  revokeTrustedComputer,
} from './src/api/keyless';

import PairingScanner from './src/components/PairingScanner';

import type { Activity } from './src/screens/Dashboard';
import HomeScreen from './src/screens/HomeScreen';
import ComputerTrustSetupScreen from './src/screens/ComputerTrustSetupScreen';
import PhoneEnrollmentSetupScreen from './src/screens/PhoneEnrollmentSetupScreen';
import SignInRequestScreen from './src/screens/SignInRequestScreen';

import {
  markSetupComplete,
  addTrustedComputer,
  getAppState,
  TrustedComputer,
} from './src/storage/appState';

type Screen =
  | 'computerTrustSetup'
  | 'phoneEnrollmentSetup'
  | 'welcome'
  | 'createIdentity'
  | 'identityCreated'
  | 'protectIdentity'
  | 'biometricProtected'
  | 'connectComputer'
  | 'scanPairing'
  | 'pairConfirm'
  | 'pairingSuccess'
  | 'home'
  | 'signInRequest';

export default function App() {
  const [events,setEvents]=useState<Activity[]>([]);
  const [introSeen, setIntroSeen] = useState(false);
  async function finishSignup() {
    const result = await LocalAuthentication.authenticateAsync({
      promptMessage: 'Unlock your Keyless identity', fallbackLabel: 'Use passcode',
    });
    if (!result.success) throw new Error('Unlock your phone to finish setup.');
    await createKeylessIdentity();
    await markSetupComplete();
    setScreen('home');
    setIntroSeen(true);
  }

  const [screen, setScreen] =
    useState<Screen | null>(null);

  const [creating, setCreating] =
    useState(false);

  const [loadingPairing, setLoadingPairing] =
    useState(false);

  const [approvingPairing, setApprovingPairing] =
    useState(false);

  const [approvingAuth, setApprovingAuth] =
    useState(false);

  const [
    revokingComputer,
    setRevokingComputer,
  ] = useState(false);

  const [pairingId, setPairingId] =
    useState('');

  const [pairingSession, setPairingSession] =
    useState<PairingSession | null>(null);

  const [
    pairingStartedFromHome,
    setPairingStartedFromHome,
  ] = useState(false);

  const [
    trustedComputers,
    setTrustedComputers,
  ] = useState<TrustedComputer[]>([]);

  const [
    selectedAuthRequest,
    setSelectedAuthRequest,
  ] = useState<AuthSession | null>(null);

  // ==================================================
  // LOAD EXISTING KEYLESS STATE
  // ==================================================

  useEffect(() => {
    let active = true;
    const controller = new AbortController();
    let timeout: ReturnType<typeof setTimeout> | undefined;
    async function bootstrapKeyless() {
      try {
        const [savedState, identityExists] = await Promise.all([getAppState(), hasKeylessIdentity()]);
        if (!active) return;
        setTrustedComputers(savedState.trustedComputers);
        // Local setup decides the destination; the welcome screen remains in front.
        setScreen(savedState.setupComplete && identityExists ? 'home' : 'welcome');
        if (!savedState.setupComplete || !identityExists) return;
        const identity = await getKeylessIdentity();
        if (!active || !identity) return;
        timeout = setTimeout(() => controller.abort(), 8000);
        try {
          const computers = await getTrustedComputers(identity.credentialId, controller.signal);
          if (active) setTrustedComputers(computers.map(computer => ({computerName:computer.computerName,computerDeviceId:computer.computerDeviceId})));
        } catch {
          // Offline startup must not block navigation. Signed actions still
          // fetch current server trust before approval or revocation.
        } finally { if (timeout) clearTimeout(timeout); }
      } catch {
        if (active) setScreen('welcome');
      }
    }
    void bootstrapKeyless();
    return () => { active = false; controller.abort(); if (timeout) clearTimeout(timeout); };
  }, []);

  // ==================================================
  // CREATE PHONE IDENTITY
  // ==================================================

  async function handleCreateIdentity() {
    try {
      setCreating(true);

      const identity =
        await createKeylessIdentity();

      console.log(
        'Keyless identity created'
      );

      console.log(
        'Credential ID:',
        identity.credentialId
      );

      setScreen('identityCreated');
    } catch (error) {
      console.error(
        'Failed to create/register Keyless identity:',
        error
      );

      Alert.alert(
        'Something went wrong',
        'Keyless could not create or register your secure identity.'
      );
    } finally {
      setCreating(false);
    }
  }

  // ==================================================
  // BIOMETRIC VERIFICATION
  // ==================================================

  async function verifyBiometric(
    message = 'Verify your identity for Keyless'
  ): Promise<boolean> {
    try {
      const hasHardware =
        await LocalAuthentication.hasHardwareAsync();

      if (!hasHardware) {
        Alert.alert(
          'Biometrics unavailable',
          'This device does not support biometric authentication.'
        );

        return false;
      }

      const enrolled =
        await LocalAuthentication.isEnrolledAsync();

      if (!enrolled) {
        Alert.alert(
          'No biometric enrolled',
          'Set up a fingerprint or biometric on this device first.'
        );

        return false;
      }

      const result =
        await LocalAuthentication.authenticateAsync({
          promptMessage: message,

          cancelLabel: 'Cancel',

          fallbackLabel:
            'Use device passcode',

          disableDeviceFallback: false,
        });

      return result.success;
    } catch (error) {
      console.error(
        'Biometric error:',
        error
      );

      Alert.alert(
        'Verification failed',
        'Keyless could not verify your identity.'
      );

      return false;
    }
  }

  async function handleBiometricVerification() {
    const success =
      await verifyBiometric();

    if (success) {
      setScreen(
        'biometricProtected'
      );
    }
  }

  // ==================================================
  // HOME
  // ==================================================

  function handleConnectComputerFromHome() {
    setPairingId('');
    setPairingSession(null);

    setPairingStartedFromHome(
      true
    );

    setScreen(
      'connectComputer'
    );
  }

  function handleBackFromConnectComputer() {
    if (pairingStartedFromHome) {
      setScreen('home');

      return;
    }

    setScreen(
      'biometricProtected'
    );
  }

  // ==================================================
  // REVOKE TRUSTED COMPUTER
  // ==================================================

  function handleRevokeComputer(
    computerDeviceId: string
  ) {
    if (revokingComputer) {
      return;
    }

    const computer =
      trustedComputers.find(
        (item) =>
          item.computerDeviceId ===
          computerDeviceId
      );

    const computerName =
      computer?.computerName ??
      'this computer';

    Alert.alert(
      'Revoke computer?',
      `${computerName} will no longer be able to start Keyless sign-ins until it is paired again.`,
      [
        {
          text: 'Cancel',
          style: 'cancel',
        },
        {
          text: 'Revoke',
          style: 'destructive',
          onPress: () => {
            void performComputerRevocation(
              computerDeviceId
            );
          },
        },
      ]
    );
  }

  async function performComputerRevocation(
    computerDeviceId: string
  ) {
    try {
      setRevokingComputer(true);

      /*
       * Load the phone's existing public identity.
       *
       * The private key is NOT returned by this
       * function and is never sent to the backend.
       */
      const identity =
        await getKeylessIdentity();

      /*
       * Fetch the CURRENT trusted-computer
       * relationship from the backend.
       *
       * This gives the phone the authoritative
       * computer public key and pairedAt value
       * that must be bound into the signature.
       */
      const serverTrustedComputers =
        await getTrustedComputers(
          identity.credentialId
        );

      const trustedComputer =
        serverTrustedComputers.find(
          (computer) =>
            computer.computerDeviceId ===
            computerDeviceId
        );

      if (!trustedComputer) {
        /*
         * The backend already considers this
         * relationship inactive. Remove it from
         * the current phone UI as well.
         */
        setTrustedComputers(
          (current) =>
            current.filter(
              (computer) =>
                computer.computerDeviceId !==
                computerDeviceId
            )
        );

        Alert.alert(
          'Computer no longer trusted',
          'This computer is already no longer trusted by Keyless.'
        );

        return;
      }

      /*
       * Revocation is a persistent security action,
       * so require device verification before the
       * phone signs it.
       *
       * Keyless never receives fingerprint or face
       * data; verification is handled by the OS.
       */
      const verified =
        await verifyBiometric(
          `Revoke ${trustedComputer.computerName}`
        );

      if (!verified) {
        return;
      }

      /*
       * Sign the exact current trust relationship.
       *
       * pairedAt acts as a trust-version binding.
       * If the same computer is paired again later,
       * an old revocation signature will not match
       * the new relationship.
       */
      const signed =
        await signComputerRevocationContext({
          credentialId:
            trustedComputer.credentialId,

          computerDeviceId:
            trustedComputer.computerDeviceId,

          computerPublicKey:
            trustedComputer.computerPublicKey,

          pairedAt:
            trustedComputer.pairedAt,
        });

      console.log(
        'Trusted-computer revocation signed by phone'
      );

      /*
       * Send the signature to the backend.
       *
       * The phone private key never leaves the
       * device.
       */
      const result =
        await revokeTrustedComputer(
          trustedComputer.computerDeviceId,
          signed.credentialId,
          trustedComputer.pairedAt,
          signed.signature
        );

      console.log(
        'Trusted computer revoked:',
        result
      );

      /*
       * Remove the revoked computer from the
       * current in-memory phone UI immediately.
       *
       * On future app launches the server-side
       * trusted-computer list is refreshed again,
       * so the revoked relationship stays hidden.
       */
      setTrustedComputers(
        (current) =>
          current.filter(
            (computer) =>
              computer.computerDeviceId !==
              trustedComputer.computerDeviceId
          )
      );

      /*
       * If the currently selected request belongs
       * to this computer, clear it. The server also
       * expires pending requests for the revoked
       * relationship.
       */
      setSelectedAuthRequest(
        (current) =>
          current?.computerDeviceId ===
          trustedComputer.computerDeviceId
            ? null
            : current
      );

      Alert.alert(
        'Computer revoked',
        `${trustedComputer.computerName} can no longer start Keyless sign-ins. Pair it again if you want to trust it in the future.`
      );
    } catch (error) {
      console.error(
        'Trusted computer revocation failed:',
        error
      );

      Alert.alert(
        'Could not revoke computer',
        error instanceof Error
          ? error.message
          : 'Keyless could not securely revoke this computer.'
      );
    } finally {
      setRevokingComputer(false);
    }
  }

  // ==================================================
  // REVIEW SIGN-IN REQUEST
  // ==================================================

  function handleReviewSignIn(
    request: AuthSession
  ) {
    setSelectedAuthRequest(
      request
    );

    setScreen(
      'signInRequest'
    );
  }

  function handleBackFromSignInRequest() {
    if (approvingAuth) {
      return;
    }

    setSelectedAuthRequest(
      null
    );

    setScreen('home');
  }

  // ==================================================
  // APPROVE SIGN-IN REQUEST
  // ==================================================

  async function handleApproveSignIn() {
    if (!selectedAuthRequest) {
      return;
    }

    try {
      setApprovingAuth(true);

      /*
       * Fetch the request again before
       * biometric approval.
       *
       * This makes sure we aren't signing
       * an old request that has already
       * expired or changed status.
       */
      const currentRequest =
        await getAuthSession(
          selectedAuthRequest.authId
        );

      if (
        currentRequest.status ===
        'expired'
      ) {
        Alert.alert(
          'Sign-in expired',
          'This sign-in request has expired. Start a new request from the app or website.'
        );

        setSelectedAuthRequest(
          null
        );

        setScreen('home');

        return;
      }

      if (
        currentRequest.status !==
        'pending'
      ) {
        Alert.alert(
          'Sign-in unavailable',
          `This sign-in request is already ${currentRequest.status}.`
        );

        setSelectedAuthRequest(
          null
        );

        setScreen('home');

        return;
      }

      /*
       * The backend supplies the public key
       * that was saved when this computer
       * became trusted.
       */
      if (
        !currentRequest.computerPublicKey
      ) {
        throw new Error(
          'Trusted computer public key is missing.'
        );
      }

      /*
       * Ask the operating system to verify
       * the person holding this phone.
       *
       * Keyless never receives fingerprint
       * or face data.
       */
      const verified =
        await verifyBiometric(
          `Sign in to ${currentRequest.appName}`
        );

      if (!verified) {
        return;
      }

      /*
       * Sign the entire authentication
       * context using the phone's Keyless
       * private credential.
       *
       * The signature is bound to:
       *
       * - auth request ID
       * - random challenge
       * - computer device ID
       * - computer public key
       * - application ID
       * - application name
       * - exact registered web origin, when present
       *
       * Native app requests keep origin = null, so
       * their existing signing format remains unchanged.
       */
      const signed =
        await signAuthContext({
          authId:
            currentRequest.authId,

          challenge:
            currentRequest.challenge,

          computerDeviceId:
            currentRequest.computerDeviceId,

          computerPublicKey:
            currentRequest.computerPublicKey,

          appId:
            currentRequest.appId,

          appName:
            currentRequest.appName,

          origin:
            currentRequest.origin,
        });

      console.log(
        'Context-bound authentication request signed by phone'
      );

      if (currentRequest.origin) {
        console.log(
          'Approved web origin:',
          currentRequest.origin
        );
      }

      /*
       * Send the signature to the backend.
       *
       * The backend reconstructs the exact
       * same message and verifies it using
       * the phone's registered public key.
       */
      const result =
        await approveAuthRequest(
          currentRequest.authId,
          signed.credentialId,
          signed.signature
        );

      setEvents(previous => [{id:currentRequest.authId,title:currentRequest.appName+' sign-in approved',computer:currentRequest.computerName,time:Date.now()}, ...previous.filter(item=>item.id!==currentRequest.authId)].slice(0,20));
      console.log(
        'Authentication approved:',
        result
      );

      Alert.alert(
        'Sign-in approved',
        `${currentRequest.appName} can now complete sign-in on ${currentRequest.computerName}.`
      );

      setSelectedAuthRequest(
        null
      );

      setScreen('home');
    } catch (error) {
      console.error(
        'Authentication approval failed:',
        error
      );

      Alert.alert(
        'Could not approve sign-in',
        'Keyless could not securely approve this sign-in request. The request may have expired or the backend may be unavailable.'
      );
    } finally {
      setApprovingAuth(false);
    }
  }

  // ==================================================
  // DENY SIGN-IN REQUEST
  // ==================================================

  async function handleDenySignIn() {
    if (!selectedAuthRequest) {
      return;
    }

    try {
      setApprovingAuth(true);

      /*
       * Fetch the request again immediately before
       * signing the denial.
       *
       * This prevents the phone from signing stale
       * state if the request has already expired or
       * changed status.
       */
      const currentRequest =
        await getAuthSession(
          selectedAuthRequest.authId
        );

      if (
        currentRequest.status ===
        'expired'
      ) {
        Alert.alert(
          'Sign-in expired',
          'This sign-in request has expired. Start a new request from the app or website.'
        );

        setSelectedAuthRequest(
          null
        );

        setScreen('home');

        return;
      }

      if (
        currentRequest.status !==
        'pending'
      ) {
        Alert.alert(
          'Sign-in unavailable',
          `This sign-in request is already ${currentRequest.status}.`
        );

        setSelectedAuthRequest(
          null
        );

        setScreen('home');

        return;
      }

      /*
       * The denial signature includes the public key
       * of the trusted computer, so the backend and
       * phone must agree on the same trusted-device
       * context.
       */
      if (
        !currentRequest.computerPublicKey
      ) {
        throw new Error(
          'Trusted computer public key is missing.'
        );
      }

      /*
       * Sign a DENY-specific message.
       *
       * This message is deliberately different from
       * the approval message, so an approval signature
       * cannot be reused to deny a request and a denial
       * signature cannot be reused to approve one.
       *
       * Web denials also include the exact registered
       * website origin. Native app denials keep the
       * existing no-origin format.
       *
       * The phone private key never leaves this device.
       */
      const signed =
        await signAuthDenyContext({
          authId:
            currentRequest.authId,

          challenge:
            currentRequest.challenge,

          computerDeviceId:
            currentRequest.computerDeviceId,

          computerPublicKey:
            currentRequest.computerPublicKey,

          appId:
            currentRequest.appId,

          appName:
            currentRequest.appName,

          origin:
            currentRequest.origin,
        });

      console.log(
        'Context-bound sign-in denial signed by phone'
      );

      if (currentRequest.origin) {
        console.log(
          'Denied web origin:',
          currentRequest.origin
        );
      }

      /*
       * Send only the credential ID and signature.
       *
       * The backend reconstructs the exact deny
       * message and verifies it using the phone's
       * registered public key.
       */
      const result =
        await denyAuthRequest(
          currentRequest.authId,
          signed.credentialId,
          signed.signature
        );

      setEvents(previous => [{id:currentRequest.authId,title:currentRequest.appName+' sign-in denied',computer:currentRequest.computerName,time:Date.now()}, ...previous.filter(item=>item.id!==currentRequest.authId)].slice(0,20));
      console.log(
        'Authentication denied:',
        result
      );

      Alert.alert(
        'Sign-in denied',
        `${currentRequest.appName} was denied on ${currentRequest.computerName}.`
      );

      setSelectedAuthRequest(
        null
      );

      setScreen('home');
    } catch (error) {
      console.error(
        'Authentication denial failed:',
        error
      );

      Alert.alert(
        'Could not deny sign-in',
        'Keyless could not securely deny this sign-in request. The request may have expired or the backend may be unavailable.'
      );
    } finally {
      setApprovingAuth(false);
    }
  }

  // ==================================================
  // MANUAL PAIRING LOOKUP
  // ==================================================

  async function handleFindPairing() {
    const cleanPairingId =
      pairingId.trim();

    if (!cleanPairingId) {
      Alert.alert(
        'Pairing ID required',
        'Enter the pairing ID shown on your computer.'
      );

      return;
    }

    try {
      setLoadingPairing(true);

      const session =
        await getPairingSession(
          cleanPairingId
        );

      if (
        session.status ===
        'expired'
      ) {
        Alert.alert(
          'Pairing expired',
          'Create a new pairing request on your computer.'
        );

        return;
      }

      if (
        session.status !==
        'pending'
      ) {
        Alert.alert(
          'Pairing unavailable',
          `This pairing request is currently ${session.status}.`
        );

        return;
      }

      setPairingSession(
        session
      );

      setScreen(
        'pairConfirm'
      );
    } catch (error) {
      console.error(
        'Could not load pairing:',
        error
      );

      Alert.alert(
        'Pairing not found',
        'Keyless could not find this pairing request. Check the ID and try again.'
      );
    } finally {
      setLoadingPairing(false);
    }
  }

  // ==================================================
  // QR PAIRING LOOKUP
  // ==================================================

  async function handleScannedPairing(
    scannedPairingId: string
  ) {
    try {
      setLoadingPairing(true);

      const session =
        await getPairingSession(
          scannedPairingId
        );

      if (
        session.status ===
        'expired'
      ) {
        Alert.alert(
          'Pairing expired',
          'Create a new pairing request on your computer.'
        );

        setScreen(
          'connectComputer'
        );

        return;
      }

      if (
        session.status !==
        'pending'
      ) {
        Alert.alert(
          'Pairing unavailable',
          `This pairing request is currently ${session.status}.`
        );

        setScreen(
          'connectComputer'
        );

        return;
      }

      setPairingId(
        scannedPairingId
      );

      setPairingSession(
        session
      );

      setScreen(
        'pairConfirm'
      );
    } catch (error) {
      console.error(
        'Could not load scanned pairing:',
        error
      );

      Alert.alert(
        'Invalid pairing code',
        'Keyless could not load this pairing request.'
      );

      setScreen(
        'connectComputer'
      );
    } finally {
      setLoadingPairing(false);
    }
  }

  // ==================================================
  // APPROVE PAIRING
  // ==================================================

  async function handleApprovePairing() {
    if (!pairingSession) {
      return;
    }

    try {
      setApprovingPairing(
        true
      );

      const verified =
        await verifyBiometric(
          `Pair with ${pairingSession.computerName}`
        );

      if (!verified) {
        return;
      }

      const identity =
        await getKeylessIdentity();

      const signed =
        await signPairingContext({
          pairingId:
            pairingSession.pairingId,

          challenge:
            pairingSession.challenge,

          computerDeviceId:
            pairingSession.computerDeviceId,

          computerPublicKey:
            pairingSession.computerPublicKey,
        });

      console.log(
        'Context-bound pairing request signed by phone'
      );

      const result =
        await approvePairing(
          pairingSession.pairingId,
          signed.credentialId,
          identity.publicKey,
          'Mustafa Android Phone',
          signed.signature
        );

      console.log(
        'Pairing approved:',
        result
      );

      const trustedComputer: TrustedComputer = {
        computerName:
          pairingSession.computerName,

        computerDeviceId:
          pairingSession.computerDeviceId,
      };

      await addTrustedComputer(
        trustedComputer
      );

      setTrustedComputers(
        (current) => {
          const withoutDuplicate =
            current.filter(
              (computer) =>
                computer.computerDeviceId !==
                trustedComputer.computerDeviceId
            );

          return [
            ...withoutDuplicate,
            trustedComputer,
          ];
        }
      );

      setScreen(
        'pairingSuccess'
      );
    } catch (error) {
      console.error(
        'Pairing approval failed:',
        error
      );

      Alert.alert(
        'Could not pair computer',
        'Keyless could not securely pair this computer. Check that the backend still has your credential registered and that the pairing request has not expired.'
      );
    } finally {
      setApprovingPairing(
        false
      );
    }
  }

  // ==================================================
  // STARTUP LOADING
  // ==================================================

  if (screen === null) {
    return (
      <SafeAreaView
        style={
          styles.loadingContainer
        }
      >
        <StatusBar style="dark" />

        <ActivityIndicator
          size="large"
          color="#20211D"
        />

        <Text
          style={
            styles.loadingText
          }
        >
          Opening Keyless...
        </Text>
      </SafeAreaView>
    );
  }

  // ==================================================
  // SIGN-IN REQUEST
  // ==================================================

  if (!introSeen || screen === 'welcome') return <WelcomeScreen returning={screen !== 'welcome'} onContinue={() => setIntroSeen(true)} onFinishSignup={finishSignup} />;

  if (
    screen ===
      'signInRequest' &&
    selectedAuthRequest
  ) {
    return (
      <SignInRequestScreen
        request={
          selectedAuthRequest
        }
        approving={
          approvingAuth
        }
        onApprove={
          handleApproveSignIn
        }
        onDeny={
          handleDenySignIn
        }
        onBack={
          handleBackFromSignInRequest
        }
      />
    );
  }

  // ==================================================
  // HOME
  // ==================================================

  if (screen === 'computerTrustSetup') {
    return <ComputerTrustSetupScreen onClose={() => setScreen('home')} />;
  }

  if (screen === 'phoneEnrollmentSetup') {
    return <PhoneEnrollmentSetupScreen onClose={() => setScreen('home')} />;
  }

  if (screen === 'home') {
    const trustedComputer =
      trustedComputers.length > 0
        ? trustedComputers[
            trustedComputers.length -
              1
          ]
        : undefined;

    return (
      <HomeScreen
        events={events} pairedCount={trustedComputers.length}
        onShowWelcome={() => setIntroSeen(false)}
        onVerifyComputerSetup={() => setScreen('computerTrustSetup')}
        onReviewPhoneSetup={() => setScreen('phoneEnrollmentSetup')}
        computerName={
          trustedComputer?.computerName
        }
        computerDeviceId={
          trustedComputer?.computerDeviceId
        }
        revokingComputer={
          revokingComputer
        }
        onConnectComputer={
          handleConnectComputerFromHome
        }
        onReviewSignIn={
          handleReviewSignIn
        }
        onRevokeComputer={
          handleRevokeComputer
        }
      />
    );
  }

  // ==================================================
  // QR SCANNER
  // ==================================================

  if (
    screen === 'scanPairing'
  ) {
    return (
      <PairingScanner
        onPairingCodeScanned={
          handleScannedPairing
        }
        onCancel={() =>
          setScreen(
            'connectComputer'
          )
        }
      />
    );
  }

  // ==================================================
  // PAIRING SUCCESS
  // ==================================================

  if (
    screen ===
    'pairingSuccess'
  ) {
    return (
      <SafeAreaView
        style={styles.container}
      >
        <StatusBar style="dark" />

        <View
          style={styles.content}
        >
          <View
            style={
              styles.identityHero
            }
          >
            <View
              style={
                styles.successIcon
              }
            >
              <Text
                style={
                  styles.successIconText
                }
              >
                ✓
              </Text>
            </View>

            <Text
              style={styles.title}
            >
              {pairingSession
                ?.computerName ??
                "Mustafa's PC"}{' '}
              is connected
            </Text>

            <Text
              style={styles.subtitle}
            >
              This computer has been
              cryptographically paired
              with your Keyless
              identity.
            </Text>

            <View
              style={
                styles.infoCard
              }
            >
              <Text
                style={
                  styles.infoTitle
                }
              >
                Trusted computer
              </Text>

              <Text
                style={
                  styles.infoText
                }
              >
                Keyless has saved this
                computer as a trusted
                device on your phone.
              </Text>
            </View>
          </View>

          <View
            style={styles.bottom}
          >
            <TouchableOpacity
              style={
                styles.primaryButton
              }
              onPress={() => {
                setPairingStartedFromHome(
                  false
                );

                setScreen('home');
              }}
            >
              <Text
                style={
                  styles.primaryButtonText
                }
              >
                Continue
              </Text>
            </TouchableOpacity>
          </View>
        </View>
      </SafeAreaView>
    );
  }

  // ==================================================
  // PAIRING CONFIRMATION
  // ==================================================

  if (
    screen ===
      'pairConfirm' &&
    pairingSession
  ) {
    return (
      <SafeAreaView
        style={styles.container}
      >
        <StatusBar style="dark" />

        <View
          style={styles.content}
        >
          <TouchableOpacity
            style={
              styles.backButton
            }
            onPress={() =>
              setScreen(
                'connectComputer'
              )
            }
            disabled={
              approvingPairing
            }
          >
            <Text
              style={
                styles.backText
              }
            >
              ← Back
            </Text>
          </TouchableOpacity>

          <View
            style={
              styles.identityHero
            }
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
                PC
              </Text>
            </View>

            <Text
              style={
                styles.smallLabel
              }
            >
              PAIR WITH THIS COMPUTER?
            </Text>

            <Text
              style={styles.title}
            >
              {
                pairingSession.computerName
              }
            </Text>

            <Text
              style={styles.subtitle}
            >
              This computer is
              requesting a trusted
              relationship with your
              Keyless identity.
            </Text>

            <View
              style={
                styles.deviceCard
              }
            >
              <View>
                <Text
                  style={
                    styles.deviceLabel
                  }
                >
                  Computer
                </Text>

                <Text
                  style={
                    styles.deviceValue
                  }
                >
                  {
                    pairingSession.computerName
                  }
                </Text>
              </View>

              <View
                style={
                  styles.divider
                }
              />

              <View>
                <Text
                  style={
                    styles.deviceLabel
                  }
                >
                  Device ID
                </Text>

                <Text
                  style={
                    styles.deviceIdText
                  }
                  numberOfLines={1}
                >
                  {
                    pairingSession.computerDeviceId
                  }
                </Text>
              </View>

              <View
                style={
                  styles.divider
                }
              />

              <View>
                <Text
                  style={
                    styles.deviceLabel
                  }
                >
                  Status
                </Text>

                <Text
                  style={
                    styles.pendingText
                  }
                >
                  Pending verification
                </Text>
              </View>
            </View>

            <View
              style={
                styles.infoCard
              }
            >
              <Text
                style={
                  styles.infoTitle
                }
              >
                This computer will
                become trusted
              </Text>

              <Text
                style={
                  styles.infoText
                }
              >
                Keyless will verify
                you and
                cryptographically
                approve this exact
                computer identity.
              </Text>
            </View>
          </View>

          <View
            style={styles.bottom}
          >
            <TouchableOpacity
              style={[
                styles.primaryButton,

                approvingPairing &&
                  styles.disabledButton,
              ]}
              onPress={
                handleApprovePairing
              }
              disabled={
                approvingPairing
              }
            >
              {approvingPairing ? (
                <ActivityIndicator
                  color="#FFFFFF"
                />
              ) : (
                <Text
                  style={
                    styles.primaryButtonText
                  }
                >
                  Pair computer
                </Text>
              )}
            </TouchableOpacity>

            <TouchableOpacity
              onPress={() =>
                setScreen(
                  'connectComputer'
                )
              }
              disabled={
                approvingPairing
              }
            >
              <Text
                style={
                  styles.secondaryButton
                }
              >
                Cancel
              </Text>
            </TouchableOpacity>
          </View>
        </View>
      </SafeAreaView>
    );
  }

  // ==================================================
  // CONNECT COMPUTER
  // ==================================================

  if (
    screen ===
    'connectComputer'
  ) {
    return (
      <SafeAreaView
        style={styles.container}
      >
        <StatusBar style="dark" />

        <View
          style={styles.content}
        >
          <TouchableOpacity
            style={
              styles.backButton
            }
            onPress={
              handleBackFromConnectComputer
            }
          >
            <Text
              style={
                styles.backText
              }
            >
              ← Back
            </Text>
          </TouchableOpacity>

          <View
            style={
              styles.identityHero
            }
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
                +
              </Text>
            </View>

            <Text
              style={styles.title}
            >
              Connect a computer
            </Text>

            <Text
              style={styles.subtitle}
            >
              Scan the temporary
              pairing code shown by
              Keyless Desktop.
            </Text>

            <TouchableOpacity
              style={
                styles.scanButton
              }
              onPress={() =>
                setScreen(
                  'scanPairing'
                )
              }
            >
              <Text
                style={
                  styles.scanButtonIcon
                }
              >
                ▣
              </Text>

              <View
                style={
                  styles.scanButtonTextContainer
                }
              >
                <Text
                  style={
                    styles.scanButtonTitle
                  }
                >
                  Scan pairing code
                </Text>

                <Text
                  style={
                    styles.scanButtonSubtitle
                  }
                >
                  Use your camera
                </Text>
              </View>

              <Text
                style={
                  styles.scanButtonArrow
                }
              >
                ›
              </Text>
            </TouchableOpacity>

            <View
              style={
                styles.orContainer
              }
            >
              <View
                style={
                  styles.orLine
                }
              />

              <Text
                style={
                  styles.orText
                }
              >
                or enter manually
              </Text>

              <View
                style={
                  styles.orLine
                }
              />
            </View>

            <TextInput
              style={styles.input}
              value={pairingId}
              onChangeText={
                setPairingId
              }
              placeholder="Pairing ID"
              placeholderTextColor="#9999A1"
              autoCapitalize="none"
              autoCorrect={false}
            />

            <TouchableOpacity
              style={[
                styles.secondaryActionButton,

                loadingPairing &&
                  styles.disabledButton,
              ]}
              onPress={
                handleFindPairing
              }
              disabled={
                loadingPairing
              }
            >
              {loadingPairing ? (
                <ActivityIndicator
                  color="#20211D"
                />
              ) : (
                <Text
                  style={
                    styles.secondaryActionButtonText
                  }
                >
                  Find computer
                </Text>
              )}
            </TouchableOpacity>

            <View
              style={
                styles.infoCard
              }
            >
              <Text
                style={
                  styles.infoTitle
                }
              >
                Temporary pairing
                request
              </Text>

              <Text
                style={
                  styles.infoText
                }
              >
                Pairing codes expire
                after a few minutes
                and can only be
                approved once.
              </Text>
            </View>
          </View>
        </View>
      </SafeAreaView>
    );
  }

  // ==================================================
  // DEVICE VERIFICATION ENABLED
  // ==================================================

  if (
    screen ===
    'biometricProtected'
  ) {
    return (
      <SafeAreaView
        style={styles.container}
      >
        <StatusBar style="dark" />

        <View
          style={styles.content}
        >
          <View
            style={
              styles.identityHero
            }
          >
            <View
              style={
                styles.successIcon
              }
            >
              <Text
                style={
                  styles.successIconText
                }
              >
                ✓
              </Text>
            </View>

            <Text
              style={styles.title}
            >
              Device verification
              enabled
            </Text>

            <Text
              style={styles.subtitle}
            >
              Keyless can now ask
              your device to verify
              you before approving
              sensitive sign-ins.
            </Text>

            <View
              style={
                styles.infoCard
              }
            >
              <Text
                style={
                  styles.infoTitle
                }
              >
                Biometric data stays
                private
              </Text>

              <Text
                style={
                  styles.infoText
                }
              >
                Keyless does not
                receive your
                fingerprint or face
                data. Verification
                is handled by your
                device.
              </Text>
            </View>
          </View>

          <View
            style={styles.bottom}
          >
            <TouchableOpacity
              style={
                styles.primaryButton
              }
              onPress={() => {
                setPairingStartedFromHome(
                  false
                );

                setScreen(
                  'connectComputer'
                );
              }}
            >
              <Text
                style={
                  styles.primaryButtonText
                }
              >
                Connect a computer
              </Text>
            </TouchableOpacity>
          </View>
        </View>
      </SafeAreaView>
    );
  }

  // ==================================================
  // BIOMETRIC SETUP
  // ==================================================

  if (
    screen ===
    'protectIdentity'
  ) {
    return (
      <SafeAreaView
        style={styles.container}
      >
        <StatusBar style="dark" />

        <View
          style={styles.content}
        >
          <TouchableOpacity
            style={
              styles.backButton
            }
            onPress={() =>
              setScreen(
                'identityCreated'
              )
            }
          >
            <Text
              style={
                styles.backText
              }
            >
              ← Back
            </Text>
          </TouchableOpacity>

          <View
            style={
              styles.identityHero
            }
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
                ◎
              </Text>
            </View>

            <Text
              style={styles.title}
            >
              Only you can approve
              sign-ins
            </Text>

            <Text
              style={styles.subtitle}
            >
              Keyless uses your
              device's built-in
              verification before
              approving sensitive
              authentication
              requests.
            </Text>

            <View
              style={
                styles.infoCard
              }
            >
              <Text
                style={
                  styles.infoTitle
                }
              >
                Your biometric data
                stays private
              </Text>

              <Text
                style={
                  styles.infoText
                }
              >
                Keyless never
                receives your
                fingerprint or face
                data. Verification
                happens entirely
                through your device.
              </Text>
            </View>
          </View>

          <View
            style={styles.bottom}
          >
            <TouchableOpacity
              style={
                styles.primaryButton
              }
              onPress={
                handleBiometricVerification
              }
            >
              <Text
                style={
                  styles.primaryButtonText
                }
              >
                Verify on this
                device
              </Text>
            </TouchableOpacity>
          </View>
        </View>
      </SafeAreaView>
    );
  }

  // ==================================================
  // IDENTITY CREATED
  // ==================================================

  if (
    screen ===
    'identityCreated'
  ) {
    return (
      <SafeAreaView
        style={styles.container}
      >
        <StatusBar style="dark" />

        <View
          style={styles.content}
        >
          <View
            style={
              styles.identityHero
            }
          >
            <View
              style={
                styles.successIcon
              }
            >
              <Text
                style={
                  styles.successIconText
                }
              >
                ✓
              </Text>
            </View>

            <Text
              style={styles.title}
            >
              Identity created
            </Text>

            <Text
              style={styles.subtitle}
            >
              Your Keyless
              credential has been
              created, protected on
              this device, and
              registered with
              Keyless.
            </Text>

            <View
              style={
                styles.infoCard
              }
            >
              <Text
                style={
                  styles.infoTitle
                }
              >
                Private credential
                protected
              </Text>

              <Text
                style={
                  styles.infoText
                }
              >
                Your private
                credential stays on
                this phone. Only the
                corresponding public
                credential is sent
                to the Keyless
                service.
              </Text>
            </View>
          </View>

          <View
            style={styles.bottom}
          >
            <TouchableOpacity
              style={
                styles.primaryButton
              }
              onPress={() =>
                setScreen(
                  'protectIdentity'
                )
              }
            >
              <Text
                style={
                  styles.primaryButtonText
                }
              >
                Continue
              </Text>
            </TouchableOpacity>
          </View>
        </View>
      </SafeAreaView>
    );
  }

  // ==================================================
  // CREATE IDENTITY
  // ==================================================

  if (
    screen ===
    'createIdentity'
  ) {
    return (
      <SafeAreaView
        style={styles.container}
      >
        <StatusBar style="dark" />

        <View
          style={styles.content}
        >
          <TouchableOpacity
            style={
              styles.backButton
            }
            onPress={() =>
              setScreen(
                'welcome'
              )
            }
            disabled={creating}
          >
            <Text
              style={
                styles.backText
              }
            >
              ← Back
            </Text>
          </TouchableOpacity>

          <View
            style={
              styles.identityHero
            }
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
                ◆
              </Text>
            </View>

            <Text
              style={styles.title}
            >
              Create your Keyless
              identity
            </Text>

            <Text
              style={styles.subtitle}
            >
              Keyless will create a
              secure credential on
              this phone. Your
              private credential
              stays protected on
              your device.
            </Text>

            <View
              style={
                styles.infoCard
              }
            >
              <Text
                style={
                  styles.infoTitle
                }
              >
                Protected on your
                phone
              </Text>

              <Text
                style={
                  styles.infoText
                }
              >
                Your private
                credential never
                needs to be sent to
                Keyless.
              </Text>
            </View>
          </View>

          <View
            style={styles.bottom}
          >
            <TouchableOpacity
              style={[
                styles.primaryButton,

                creating &&
                  styles.disabledButton,
              ]}
              onPress={
                handleCreateIdentity
              }
              disabled={creating}
            >
              {creating ? (
                <ActivityIndicator
                  color="#FFFFFF"
                />
              ) : (
                <Text
                  style={
                    styles.primaryButtonText
                  }
                >
                  Create secure
                  identity
                </Text>
              )}
            </TouchableOpacity>
          </View>
        </View>
      </SafeAreaView>
    );
  }

  // ==================================================
  // WELCOME
  // ==================================================

  return (
    <SafeAreaView
      style={styles.container}
    >
      <StatusBar style="dark" />

      <View
        style={styles.content}
      >
        <View
          style={styles.logo}
        >
          <Text
            style={
              styles.logoIcon
            }
          >
            K
          </Text>
        </View>

        <Text
          style={styles.brand}
        >
          Keyless
        </Text>

        <View
          style={styles.hero}
        >
          <Text
            style={styles.title}
          >
            Your phone is your key.
          </Text>

          <Text
            style={styles.subtitle}
          >
            Sign in to your devices
            and apps without
            creating or remembering
            passwords.
          </Text>
        </View>

        <View
          style={styles.bottom}
        >
          <TouchableOpacity
            style={
              styles.primaryButton
            }
            onPress={() =>
              setScreen(
                'createIdentity'
              )
            }
          >
            <Text
              style={
                styles.primaryButtonText
              }
            >
              Get started
            </Text>
          </TouchableOpacity>

          <TouchableOpacity>
            <Text
              style={
                styles.secondaryButton
              }
            >
              How Keyless works
            </Text>
          </TouchableOpacity>

          <Text
            style={styles.footer}
          >
            Your credentials stay
            protected on your
            device.
          </Text>
        </View>
      </View>
    </SafeAreaView>
  );
}

const styles =
  StyleSheet.create({
    container: {
      flex: 1,
      backgroundColor: '#F6F6F0',
    },

    loadingContainer: {
      flex: 1,
      backgroundColor: '#F6F6F0',
      alignItems: 'center',
      justifyContent: 'center',
    },

    loadingText: {
      marginTop: 14,
      color: '#777780',
      fontSize: 14,
    },

    content: {
      flex: 1,
      paddingHorizontal: 28,
      paddingTop: 45,
      paddingBottom: 30,
    },

    logo: {
      width: 52,
      height: 52,
      borderRadius: 16,
      backgroundColor: '#20211D',
      alignItems: 'center',
      justifyContent: 'center',
    },

    logoIcon: {
      color: '#FFFFFF',
      fontSize: 26,
      fontWeight: '700',
    },

    brand: {
      marginTop: 12,
      fontSize: 18,
      fontWeight: '600',
      color: '#20211D',
    },

    hero: {
      flex: 1,
      justifyContent: 'center',
      marginTop: -40,
    },

    identityHero: {
      flex: 1,
      justifyContent: 'center',
    },

    identityIcon: {
      width: 68,
      height: 68,
      borderRadius: 22,
      backgroundColor: '#20211D',
      alignItems: 'center',
      justifyContent: 'center',
      marginBottom: 28,
    },

    identityIconText: {
      color: '#FFFFFF',
      fontSize: 20,
      fontWeight: '700',
    },

    successIcon: {
      width: 68,
      height: 68,
      borderRadius: 34,
      backgroundColor: '#E7F8ED',
      alignItems: 'center',
      justifyContent: 'center',
      marginBottom: 28,
    },

    successIconText: {
      color: '#169B45',
      fontSize: 32,
      fontWeight: '700',
    },

    smallLabel: {
      marginBottom: 10,
      color: '#888892',
      fontSize: 12,
      fontWeight: '600',
      letterSpacing: 1,
    },

    title: {
      fontSize: 40,
      lineHeight: 46,
      fontWeight: '700',
      letterSpacing: -1.3,
      color: '#20211D',
    },

    subtitle: {
      marginTop: 20,
      fontSize: 18,
      lineHeight: 27,
      color: '#616358',
    },

    infoCard: {
      marginTop: 26,
      padding: 20,
      backgroundColor: '#FFFFFF',
      borderRadius: 18,
      borderWidth: 1,
      borderColor: '#E5E5EA',
    },

    infoTitle: {
      fontSize: 16,
      fontWeight: '600',
      color: '#20211D',
    },

    infoText: {
      marginTop: 6,
      fontSize: 14,
      lineHeight: 21,
      color: '#616358',
    },

    input: {
      height: 58,
      paddingHorizontal: 18,
      backgroundColor: '#FFFFFF',
      borderWidth: 1,
      borderColor: '#DCDCE2',
      borderRadius: 16,
      color: '#20211D',
      fontSize: 15,
    },

    deviceCard: {
      marginTop: 26,
      padding: 20,
      backgroundColor: '#FFFFFF',
      borderRadius: 18,
      borderWidth: 1,
      borderColor: '#E5E5EA',
    },

    deviceLabel: {
      color: '#888892',
      fontSize: 12,
    },

    deviceValue: {
      marginTop: 4,
      color: '#20211D',
      fontSize: 17,
      fontWeight: '600',
    },

    deviceIdText: {
      marginTop: 4,
      color: '#55555D',
      fontSize: 13,
    },

    divider: {
      height: 1,
      backgroundColor: '#EAEAE2',
      marginVertical: 16,
    },

    pendingText: {
      marginTop: 4,
      color: '#A16A00',
      fontSize: 15,
      fontWeight: '500',
    },

    scanButton: {
      marginTop: 30,
      minHeight: 76,
      paddingHorizontal: 18,
      borderRadius: 18,
      backgroundColor: '#20211D',
      flexDirection: 'row',
      alignItems: 'center',
    },

    scanButtonIcon: {
      color: '#FFFFFF',
      fontSize: 28,
      marginRight: 16,
    },

    scanButtonTextContainer: {
      flex: 1,
    },

    scanButtonTitle: {
      color: '#FFFFFF',
      fontSize: 17,
      fontWeight: '600',
    },

    scanButtonSubtitle: {
      marginTop: 3,
      color: '#B8B8BF',
      fontSize: 13,
    },

    scanButtonArrow: {
      color: '#FFFFFF',
      fontSize: 30,
      fontWeight: '300',
    },

    orContainer: {
      marginVertical: 24,
      flexDirection: 'row',
      alignItems: 'center',
      gap: 12,
    },

    orLine: {
      flex: 1,
      height: 1,
      backgroundColor: '#DEDEE3',
    },

    orText: {
      color: '#888892',
      fontSize: 13,
    },

    secondaryActionButton: {
      marginTop: 12,
      height: 54,
      backgroundColor: '#FFFFFF',
      borderRadius: 16,
      borderWidth: 1,
      borderColor: '#DCDCE2',
      alignItems: 'center',
      justifyContent: 'center',
    },

    secondaryActionButtonText: {
      color: '#20211D',
      fontSize: 16,
      fontWeight: '600',
    },

    bottom: {
      gap: 18,
    },

    primaryButton: {
      height: 58,
      backgroundColor: '#20211D',
      borderRadius: 18,
      alignItems: 'center',
      justifyContent: 'center',
    },

    disabledButton: {
      opacity: 0.6,
    },

    primaryButtonText: {
      color: '#FFFFFF',
      fontSize: 17,
      fontWeight: '600',
    },

    secondaryButton: {
      textAlign: 'center',
      fontSize: 16,
      fontWeight: '500',
      color: '#44444C',
    },

    footer: {
      marginTop: 8,
      textAlign: 'center',
      fontSize: 13,
      color: '#9999A1',
    },

    backButton: {
      alignSelf: 'flex-start',
    },

    backText: {
      fontSize: 16,
      color: '#44444C',
    },
  });
