import { Platform } from 'react-native';

// Public endpoint only. Never place private keys or tokens in EXPO_PUBLIC variables.
const configured = process.env.EXPO_PUBLIC_KEYLESS_SERVER_URL?.trim();
function serverAddress(): string {
  if (!configured && Platform.OS === 'android') return 'http://10.0.2.2:3000';
  if (!configured) throw new Error('Set the PC address first: node scripts/configure-server.cjs http://YOUR_PC_IP:3000');
  const url = new URL(configured);
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.search || url.hash || (url.pathname !== '/' && url.pathname !== '')) {
    throw new Error('Keyless server must be an HTTP(S) origin without a path, credentials, or query.');
  }
  return url.origin;
}
export const KEYLESS_SERVER = serverAddress();
