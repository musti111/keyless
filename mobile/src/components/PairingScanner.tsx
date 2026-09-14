import { useRef, useState } from 'react';
import {
  ActivityIndicator,
  StyleSheet,
  Text,
  TouchableOpacity,
  View,
} from 'react-native';

import {
  BarcodeScanningResult,
  CameraView,
  useCameraPermissions,
} from 'expo-camera';

type Props = {
  onPairingCodeScanned: (pairingId: string) => void;
  onCancel: () => void;
};

export default function PairingScanner({
  onPairingCodeScanned,
  onCancel,
}: Props) {
  const [permission, requestPermission] =
    useCameraPermissions();

  const [scanned, setScanned] =
    useState(false);

  const accepted = useRef(false);
  const [scanMessage, setScanMessage] = useState('');

  if (!permission) {
    return (
      <View style={styles.center}>
        <ActivityIndicator size="large" />
      </View>
    );
  }

  if (!permission.granted) {
    return (
      <View style={styles.permissionContainer}>
        <Text style={styles.title}>
          Camera access required
        </Text>

        <Text style={styles.subtitle}>
          Keyless uses your camera to scan temporary
          computer pairing codes.
        </Text>

        <TouchableOpacity
          style={styles.primaryButton}
          onPress={requestPermission}
        >
          <Text style={styles.primaryButtonText}>
            Allow camera
          </Text>
        </TouchableOpacity>

        <TouchableOpacity onPress={onCancel}>
          <Text style={styles.cancelText}>
            Cancel
          </Text>
        </TouchableOpacity>
      </View>
    );
  }

  function handleBarcodeScanned(result: BarcodeScanningResult) {
    if (accepted.current) return;
    let payload: unknown;
    try {
      payload = JSON.parse(result.data);
    } catch {
      setScanMessage('This is not a Keyless computer-pairing code. Scan the code shown by Keyless Desktop.');
      return;
    }
    if (!payload || typeof payload !== 'object' ||
        !('type' in payload) || payload.type !== 'keyless-pairing' ||
        !('version' in payload) || payload.version !== 1 ||
        !('pairingId' in payload) || typeof payload.pairingId !== 'string' ||
        !payload.pairingId.trim()) {
      setScanMessage('This is not a supported Keyless pairing code. Create a fresh code on your computer.');
      return;
    }
    // Lock immediately; camera callbacks can arrive before React renders again.
    accepted.current = true;
    setScanned(true);
    setScanMessage('Code recognised. Checking the computer…');
    onPairingCodeScanned(payload.pairingId);
  }

  return (
    <View style={styles.container}>
      <CameraView
        style={StyleSheet.absoluteFill}
        facing="back"
        barcodeScannerSettings={{
          barcodeTypes: ['qr'],
        }}
        onBarcodeScanned={
          scanned
            ? undefined
            : handleBarcodeScanned
        }
      />

      <View style={styles.overlay}>
        <View style={styles.top}>
          <TouchableOpacity
            onPress={onCancel}
          >
            <Text style={styles.cancelTextLight}>
              Cancel
            </Text>
          </TouchableOpacity>

          <Text style={styles.scanTitle}>
            Scan pairing code
          </Text>

          <Text style={styles.scanSubtitle}>
            Scan a fresh code from Keyless Desktop.
            Keep the whole square visible and hold steady.
          </Text>
        </View>

        <View style={styles.scannerFrame} />

        <View style={styles.bottom}>
          <Text style={styles.bottomText} accessibilityLiveRegion="polite">
            {scanMessage || 'Pairing codes expire after 5 minutes. Only connect a computer you intend to trust.'}
          </Text>
        </View>
      </View>
    </View>
  );
}

const styles =
  StyleSheet.create({
    container: {
      flex: 1,
      backgroundColor: '#000000',
    },

    center: {
      flex: 1,
      alignItems: 'center',
      justifyContent: 'center',
    },

    permissionContainer: {
      flex: 1,
      paddingHorizontal: 28,
      justifyContent: 'center',
      backgroundColor: '#F7F7FA',
    },

    title: {
      fontSize: 36,
      lineHeight: 42,
      fontWeight: '700',
      color: '#111111',
    },

    subtitle: {
      marginTop: 16,
      fontSize: 17,
      lineHeight: 25,
      color: '#66666F',
    },

    primaryButton: {
      marginTop: 32,
      height: 58,
      borderRadius: 18,
      backgroundColor: '#111111',
      alignItems: 'center',
      justifyContent: 'center',
    },

    primaryButtonText: {
      color: '#FFFFFF',
      fontSize: 17,
      fontWeight: '600',
    },

    cancelText: {
      marginTop: 20,
      textAlign: 'center',
      fontSize: 16,
      color: '#55555D',
    },

    overlay: {
      flex: 1,
      paddingHorizontal: 28,
      paddingVertical: 55,
      justifyContent: 'space-between',
      backgroundColor: 'rgba(0,0,0,0.25)',
    },

    top: {
      alignItems: 'center',
    },

    cancelTextLight: {
      alignSelf: 'flex-start',
      color: '#FFFFFF',
      fontSize: 16,
      marginBottom: 28,
    },

    scanTitle: {
      color: '#FFFFFF',
      fontSize: 30,
      fontWeight: '700',
    },

    scanSubtitle: {
      marginTop: 10,
      color: '#E5E5E5',
      fontSize: 16,
      textAlign: 'center',
    },

    scannerFrame: {
      alignSelf: 'center',
      width: 260,
      height: 260,
      borderWidth: 3,
      borderColor: '#FFFFFF',
      borderRadius: 28,
      backgroundColor: 'transparent',
    },

    bottom: {
      alignItems: 'center',
    },

    bottomText: {
      color: '#E5E5E5',
      textAlign: 'center',
      fontSize: 14,
      lineHeight: 20,
    },
  });