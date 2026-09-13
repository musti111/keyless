const fs = require('node:fs');
const path = require('node:path');

function validate(value) {
  const url = new URL(value);
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.search || url.hash || url.pathname !== '/') {
    throw new Error('Enter only the server address, such as http://192.168.1.20:3000.');
  }
  const host = url.hostname;
  const parts = host.split('.').map(Number);
  const ipv4 = parts.length === 4 && parts.every(n => Number.isInteger(n) && n >= 0 && n <= 255);
  const privateIP = ipv4 && (parts[0] === 10 || (parts[0] === 192 && parts[1] === 168) || (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31));
  if (host === 'localhost' || host === '[::1]' || (ipv4 && parts[0] === 127) || host === '10.0.2.2') {
    throw new Error('Use your Windows PC’s Wi-Fi/Ethernet IPv4 address, not localhost or the emulator address.');
  }
  if (url.protocol === 'http:' && !privateIP && !host.endsWith('.local')) {
    throw new Error('HTTP is allowed here only for a private-network IP or .local hostname. Use HTTPS for other hosts.');
  }
  return url.origin;
}
if (require.main === module) {
  try {
    if (!process.argv[2]) throw new Error('Usage: node scripts/configure-server.cjs http://YOUR_PC_IP:3000');
    const origin = validate(process.argv[2]);
    fs.writeFileSync(path.join(__dirname, '..', '.env.local'), 'EXPO_PUBLIC_KEYLESS_SERVER_URL=' + origin + '\n');
    console.log('PC address saved. Restart Metro and reload the app if it was already running.');
  } catch (error) { console.error(error.message); process.exitCode = 1; }
}
module.exports = { validate };
