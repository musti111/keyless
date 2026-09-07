import express from 'express';
import cors from 'cors';
import crypto from 'crypto';
import nacl from 'tweetnacl';

const app = express();
const PORT = 3000;

app.use(cors());
app.use(express.json());

type Credential = {
  credentialId: string;
  publicKey: string;
  deviceName: string;
};

type PairingStatus = 'pending' | 'approved' | 'expired';

type PairingSession = {
  pairingId: string;
  challenge: string;
  computerName: string;
  createdAt: number;
  expiresAt: number;
  status: PairingStatus;
  credentialId?: string;
};

const credentials = new Map<string, Credential>();
const pairingSessions = new Map<string, PairingSession>();

app.get('/health', (_req, res) => {
  res.json({
    status: 'ok',
    service: 'Keyless',
  });
});

app.post('/credentials/register', (req, res) => {
  const { credentialId, publicKey, deviceName } = req.body;

  if (!credentialId || !publicKey) {
    return res.status(400).json({
      error: 'credentialId and publicKey are required',
    });
  }

  credentials.set(credentialId, {
    credentialId,
    publicKey,
    deviceName: deviceName || 'Unknown device',
  });

  console.log(`Credential registered: ${credentialId}`);

  return res.json({
    success: true,
    credentialId,
  });
});

app.post('/pairing/start', (req, res) => {
  const computerName = req.body.computerName || 'Unknown computer';

  const pairingId = crypto.randomUUID();

  const challenge = crypto
    .randomBytes(32)
    .toString('base64url');

  const now = Date.now();

  const session: PairingSession = {
    pairingId,
    challenge,
    computerName,
    createdAt: now,
    expiresAt: now + 5 * 60 * 1000,
    status: 'pending',
  };

  pairingSessions.set(pairingId, session);

  console.log('');
  console.log(`Pairing started for ${computerName}`);
  console.log(`Pairing ID: ${pairingId}`);
  console.log('');

  return res.json(session);
});

app.get('/pairing/:pairingId', (req, res) => {
  const session = pairingSessions.get(req.params.pairingId);

  if (!session) {
    return res.status(404).json({
      error: 'Pairing session not found',
    });
  }

  if (
    session.status === 'pending' &&
    Date.now() > session.expiresAt
  ) {
    session.status = 'expired';
  }

  return res.json(session);
});

app.post('/pairing/:pairingId/approve', (req, res) => {
  const session = pairingSessions.get(req.params.pairingId);

  if (!session) {
    return res.status(404).json({
      error: 'Pairing session not found',
    });
  }

  if (session.status !== 'pending') {
    return res.status(400).json({
      error: `Pairing session is ${session.status}`,
    });
  }

  if (Date.now() > session.expiresAt) {
    session.status = 'expired';

    return res.status(400).json({
      error: 'Pairing session expired',
    });
  }

  const { credentialId, signature } = req.body;

  if (!credentialId || !signature) {
    return res.status(400).json({
      error: 'credentialId and signature are required',
    });
  }

  const credential = credentials.get(credentialId);

  if (!credential) {
    return res.status(404).json({
      error: 'Credential not found',
    });
  }

  try {
    const challengeBytes = Buffer.from(
      session.challenge,
      'base64url'
    );

    const signatureBytes = Buffer.from(
      signature,
      'base64'
    );

    const publicKeyBytes = Buffer.from(
      credential.publicKey,
      'base64'
    );

    const valid = nacl.sign.detached.verify(
      challengeBytes,
      signatureBytes,
      publicKeyBytes
    );

    if (!valid) {
      console.log('Invalid pairing signature');

      return res.status(401).json({
        error: 'Invalid signature',
      });
    }

    session.status = 'approved';
    session.credentialId = credentialId;

    console.log('');
    console.log('✓ Pairing approved');
    console.log(`Computer: ${session.computerName}`);
    console.log(`Credential: ${credentialId}`);
    console.log('');

    return res.json({
      success: true,
      pairingId: session.pairingId,
      computerName: session.computerName,
      status: session.status,
    });
  } catch (error) {
    console.error('Pairing verification error:', error);

    return res.status(500).json({
      error: 'Could not verify pairing signature',
    });
  }
});

app.listen(PORT, () => {
  console.log('');
  console.log('Keyless backend running');
  console.log(`http://localhost:${PORT}`);
  console.log('');
});