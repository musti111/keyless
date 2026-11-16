import fs from 'node:fs';
import path from 'node:path';

import {
  createServer,
  IncomingMessage,
  ServerResponse,
} from 'node:http';

import {
  createHash,
  createPublicKey,
  randomBytes,
  randomInt,
  sign,
  timingSafeEqual,
  verify,
} from 'node:crypto';

import {
  getDesktopIdentity,
} from './identity';

// ==================================================
// CONFIG
// ==================================================

const AGENT_HOST =
  '127.0.0.1';

const AGENT_PORT =
  4100;

const ALLOWED_BROWSER_ORIGIN =
  'http://localhost:4000';

const WEB_APP_ID =
  'web-demo';

const WEB_APP_NAME =
  'Web Demo';

const DESKTOP_PRIVATE_KEY_PATH =
  path.join(
    process.cwd(),
    '.keyless',
    'desktop-private.pem'
  );

const BROWSER_CLIENT_PATH =
  path.join(
    process.cwd(),
    '.keyless',
    'web-browser-client.json'
  );

const BROWSER_BOOTSTRAP_TTL_MS =
  10 * 60 * 1000;

const MAX_BROWSER_BOOTSTRAP_ATTEMPTS = 5;

const BROWSER_CHALLENGE_TTL_MS =
  30 * 1000;

const MAX_PENDING_BROWSER_CHALLENGES =
  100;

// ==================================================
// TYPES
// ==================================================

type DesktopProofRequest = {
  proofId: string;
  challenge: string;

  computerDeviceId: string;
  computerPublicKey: string;

  appId: string;
  appName: string;

  origin: string;

  expiresAt: number;
};

type BrowserPublicJwk = {
  kty: 'EC';
  crv: 'P-256';
  x: string;
  y: string;
};

type BrowserClientRecord = {
  version: 1;

  clientId: string;
  origin: string;

  publicKeyJwk:
    BrowserPublicJwk;

  registeredAt: number;
};

type BrowserBootstrap = {
  attempts: number;
  code: string;
  expiresAt: number;
};

type BrowserChallenge = {
  challengeId: string;
  nonce: string;

  clientId: string;
  origin: string;

  createdAt: number;
  expiresAt: number;

  status:
    | 'pending'
    | 'used';

  usedAt:
    | number
    | null;
};

type BrowserRegistrationRequest = {
  clientId: string;

  publicKeyJwk:
    BrowserPublicJwk;

  bootstrapCode: string;
  registrationNonce: string;

  signature: string;
};

type BrowserChallengeRequest = {
  clientId: string;
};

// ==================================================
// IN-MEMORY BROWSER AUTH STATE
// ==================================================

let browserBootstrap:
  BrowserBootstrap | null =
    null;

const browserChallenges =
  new Map<
    string,
    BrowserChallenge
  >();

// ==================================================
// RESPONSE HELPERS
// ==================================================

function setCorsHeaders(
  req: IncomingMessage,
  res: ServerResponse
) {
  const origin =
    req.headers.origin;

  if (
    origin ===
    ALLOWED_BROWSER_ORIGIN
  ) {
    res.setHeader(
      'Access-Control-Allow-Origin',
      ALLOWED_BROWSER_ORIGIN
    );

    res.setHeader(
      'Vary',
      'Origin'
    );
  }

  res.setHeader(
    'Access-Control-Allow-Methods',
    'GET, POST, OPTIONS'
  );

  res.setHeader(
    'Access-Control-Allow-Headers',
    [
      'Content-Type',
      'X-Keyless-Client-Id',
      'X-Keyless-Challenge-Id',
      'X-Keyless-Browser-Signature',
    ].join(', ')
  );

  res.setHeader(
    'Cache-Control',
    'no-store'
  );
}

function sendJson(
  req: IncomingMessage,
  res: ServerResponse,
  statusCode: number,
  body: unknown
) {
  setCorsHeaders(
    req,
    res
  );

  res.statusCode =
    statusCode;

  res.setHeader(
    'Content-Type',
    'application/json; charset=utf-8'
  );

  res.end(
    JSON.stringify(
      body
    )
  );
}

// ==================================================
// ORIGIN VALIDATION
// ==================================================

function browserOriginIsAllowed(
  req: IncomingMessage
): boolean {
  return (
    req.headers.origin ===
    ALLOWED_BROWSER_ORIGIN
  );
}

// ==================================================
// REQUEST BODY
// ==================================================

async function readJsonBody(
  req: IncomingMessage
): Promise<unknown> {
  const chunks:
    Buffer[] =
      [];

  let totalLength =
    0;

  const MAX_BODY_BYTES =
    32 * 1024;

  for await (
    const chunk of req
  ) {
    const buffer =
      Buffer.isBuffer(
        chunk
      )
        ? chunk
        : Buffer.from(
            chunk
          );

    totalLength +=
      buffer.length;

    if (
      totalLength >
      MAX_BODY_BYTES
    ) {
      throw new Error(
        'Request body is too large.'
      );
    }

    chunks.push(
      buffer
    );
  }

  const raw =
    Buffer.concat(
      chunks
    ).toString(
      'utf8'
    );

  if (!raw) {
    return {};
  }

  return JSON.parse(
    raw
  );
}

// ==================================================
// HEADER HELPER
// ==================================================

function getSingleHeader(
  req: IncomingMessage,
  name: string
): string | null {
  const value =
    req.headers[
      name.toLowerCase()
    ];

  if (
    typeof value ===
    'string'
  ) {
    return value;
  }

  if (
    Array.isArray(
      value
    ) &&
    value.length ===
      1
  ) {
    return value[0];
  }

  return null;
}

// ==================================================
// HASH HELPER
// ==================================================

function sha256Base64Url(
  value: string
): string {
  return createHash(
    'sha256'
  )
    .update(
      value,
      'utf8'
    )
    .digest(
      'base64url'
    );
}

// ==================================================
// TIMING-SAFE STRING CHECK
// ==================================================

function safeStringEquals(
  first: string,
  second: string
): boolean {
  const firstBytes =
    Buffer.from(
      first,
      'utf8'
    );

  const secondBytes =
    Buffer.from(
      second,
      'utf8'
    );

  if (
    firstBytes.length !==
    secondBytes.length
  ) {
    return false;
  }

  return timingSafeEqual(
    firstBytes,
    secondBytes
  );
}

// ==================================================
// BROWSER CLIENT STORAGE
// ==================================================

function validateBrowserPublicJwk(
  value: unknown
): value is BrowserPublicJwk {
  if (
    typeof value !==
      'object' ||
    value ===
      null
  ) {
    return false;
  }

  const candidate =
    value as Partial<
      BrowserPublicJwk
    >;

  return (
    candidate.kty ===
      'EC' &&
    candidate.crv ===
      'P-256' &&
    typeof candidate.x ===
      'string' &&
    candidate.x.length >
      0 &&
    typeof candidate.y ===
      'string' &&
    candidate.y.length >
      0
  );
}

function loadBrowserClients():
  BrowserClientRecord[] {
  if (
    !fs.existsSync(
      BROWSER_CLIENT_PATH
    )
  ) {
    return [];
  }

  const raw =
    fs.readFileSync(
      BROWSER_CLIENT_PATH,
      'utf8'
    );

  if (!raw.trim()) {
    throw new Error('Stored Keyless browser client record is invalid.');
  }

  const parsed =
    JSON.parse(
      raw
    );

  const candidates:
    unknown[] =
    Array.isArray(
      parsed
    )
      ? parsed
      : [parsed];

  const records:
    BrowserClientRecord[] =
    [];

  for (const item of candidates) {
    if (
      typeof item !==
        'object' ||
      item ===
        null
    ) {
      throw new Error('Stored Keyless browser client record is invalid.');
    }

    const candidate =
      item as Partial<
        BrowserClientRecord
      >;

    if (
      candidate.version !==
        1 ||
      typeof candidate.clientId !==
        'string' ||
      !candidate.clientId ||
      candidate.origin !==
        ALLOWED_BROWSER_ORIGIN ||
      !validateBrowserPublicJwk(
        candidate.publicKeyJwk
      ) ||
      typeof candidate.registeredAt !==
        'number' ||
      !Number.isFinite(
        candidate.registeredAt
      )
    ) {
      throw new Error(
        'Stored Keyless browser client record is invalid.'
      );
    }

    records.push({
      version:
        1,

      clientId:
        candidate.clientId,

      origin:
        candidate.origin,

      publicKeyJwk:
        candidate.publicKeyJwk,

      registeredAt:
        candidate.registeredAt,
    });
  }

  return records;
}

function loadBrowserClient():
  BrowserClientRecord | null {
  const clients =
    loadBrowserClients();

  return clients[0] ?? null;
}

function saveBrowserClients(
  records:
    BrowserClientRecord[]
) {
  fs.mkdirSync(
    path.dirname(
      BROWSER_CLIENT_PATH
    ),
    {
      recursive:
        true,
    }
  );

  fs.writeFileSync(
    BROWSER_CLIENT_PATH,
    JSON.stringify(
      records,
      null,
      2
    ),
    {
      encoding:
        'utf8',

      mode:
        0o600,
    }
  );
}

function saveBrowserClient(
  record:
    BrowserClientRecord
) {
  const records =
    loadBrowserClients();

  const existingIndex =
    records.findIndex(
      (client) =>
        client.clientId ===
        record.clientId
    );

  if (existingIndex >= 0) {
    records[existingIndex] =
      record;
  } else {
    records.push(
      record
    );
  }

  saveBrowserClients(
    records
  );
}

// ==================================================
// BROWSER BOOTSTRAP
// ==================================================

function createBootstrapCode():
  BrowserBootstrap {
  const code =
    randomInt(
      0,
      100_000_000
    )
      .toString()
      .padStart(
        8,
        '0'
      );

  return {
    attempts: 0,
    code,

    expiresAt:
      Date.now() +
      BROWSER_BOOTSTRAP_TTL_MS,
  };
}

function ensureBrowserBootstrap():
  BrowserBootstrap {
  // Keep the printed code, even after expiry, until the agent restarts.
  // HTTP requests must not silently replace it with an unprinted code.
  if (browserBootstrap) {
    return browserBootstrap;
  }

  browserBootstrap =
    createBootstrapCode();

  return browserBootstrap;
}

// ==================================================
// BROWSER REGISTRATION MESSAGE
// ==================================================

function createBrowserRegistrationMessage(
  request:
    BrowserRegistrationRequest
): string {
  return JSON.stringify({
    type:
      'keyless-browser-agent-register-v1',

    clientId:
      request.clientId,

    origin:
      ALLOWED_BROWSER_ORIGIN,

    publicKeyJwk: {
      kty:
        request.publicKeyJwk.kty,

      crv:
        request.publicKeyJwk.crv,

      x:
        request.publicKeyJwk.x,

      y:
        request.publicKeyJwk.y,
    },

    bootstrapCode:
      request.bootstrapCode,

    registrationNonce:
      request.registrationNonce,
  });
}

// ==================================================
// BROWSER SIGNATURE VERIFICATION
// ==================================================

function verifyBrowserSignature(
  publicKeyJwk:
    BrowserPublicJwk,
  message: string,
  signatureBase64: string
): boolean {
  try {
    const publicKey =
      createPublicKey({
        key:
          publicKeyJwk as any,

        format:
          'jwk',
      });

    return verify(
      'sha256',

      Buffer.from(
        message,
        'utf8'
      ),

      {
        key:
          publicKey,

        dsaEncoding:
          'ieee-p1363',
      },

      Buffer.from(
        signatureBase64,
        'base64'
      )
    );
  } catch {
    return false;
  }
}

// ==================================================
// BROWSER REGISTRATION VALIDATION
// ==================================================

function validateBrowserRegistration(
  body: unknown
):
  | {
      ok: true;
      request:
        BrowserRegistrationRequest;
    }
  | {
      ok: false;
      error: string;
    } {
  if (
    typeof body !==
      'object' ||
    body ===
      null
  ) {
    return {
      ok:
        false,

      error:
        'Invalid browser registration body.',
    };
  }

  const candidate =
    body as Partial<
      BrowserRegistrationRequest
    >;

  if (
    typeof candidate.clientId !==
      'string' ||
    !candidate.clientId ||
    typeof candidate.bootstrapCode !==
      'string' ||
    !candidate.bootstrapCode ||
    typeof candidate.registrationNonce !==
      'string' ||
    !candidate.registrationNonce ||
    typeof candidate.signature !==
      'string' ||
    !candidate.signature ||
    !validateBrowserPublicJwk(
      candidate.publicKeyJwk
    )
  ) {
    return {
      ok:
        false,

      error:
        'Browser registration context is incomplete.',
    };
  }

  if (
    candidate.clientId.length >
      200 ||
    candidate.registrationNonce.length >
      200 ||
    candidate.signature.length >
      1000
  ) {
    return {
      ok:
        false,

      error:
        'Browser registration context is outside the allowed size.',
    };
  }

  return {
    ok:
      true,

    request: {
      clientId:
        candidate.clientId,

      publicKeyJwk:
        candidate.publicKeyJwk,

      bootstrapCode:
        candidate.bootstrapCode,

      registrationNonce:
        candidate.registrationNonce,

      signature:
        candidate.signature,
    },
  };
}

// ==================================================
// BROWSER CHALLENGE VALIDATION
// ==================================================

function validateBrowserChallengeRequest(
  body: unknown
):
  | {
      ok: true;
      request:
        BrowserChallengeRequest;
    }
  | {
      ok: false;
      error: string;
    } {
  if (
    typeof body !==
      'object' ||
    body ===
      null
  ) {
    return {
      ok:
        false,

      error:
        'Invalid browser challenge body.',
    };
  }

  const candidate =
    body as Partial<
      BrowserChallengeRequest
    >;

  if (
    typeof candidate.clientId !==
      'string' ||
    !candidate.clientId
  ) {
    return {
      ok:
        false,

      error:
        'Browser client ID is required.',
    };
  }

  return {
    ok:
      true,

    request: {
      clientId:
        candidate.clientId,
    },
  };
}

// ==================================================
// BROWSER CHALLENGE HOUSEKEEPING
// ==================================================

function cleanupBrowserChallenges() {
  const now =
    Date.now();

  for (
    const [
      challengeId,
      challenge,
    ]
    of browserChallenges
  ) {
    const removable =
      challenge.expiresAt <=
        now ||
      (
        challenge.status ===
          'used' &&
        challenge.usedAt !==
          null &&
        challenge.usedAt <
          now -
          60 * 1000
      );

    if (
      removable
    ) {
      browserChallenges.delete(
        challengeId
      );
    }
  }
}

function createBrowserChallenge(
  client:
    BrowserClientRecord
): BrowserChallenge {
  cleanupBrowserChallenges();

  if (
    browserChallenges.size >=
    MAX_PENDING_BROWSER_CHALLENGES
  ) {
    throw new Error(
      'Too many browser challenges are pending.'
    );
  }

  const createdAt =
    Date.now();

  const challenge:
    BrowserChallenge = {
      challengeId:
        randomBytes(
          24
        ).toString(
          'base64url'
        ),

      nonce:
        randomBytes(
          32
        ).toString(
          'base64url'
        ),

      clientId:
        client.clientId,

      origin:
        client.origin,

      createdAt,

      expiresAt:
        createdAt +
        BROWSER_CHALLENGE_TTL_MS,

      status:
        'pending',

      usedAt:
        null,
    };

  browserChallenges.set(
    challenge.challengeId,
    challenge
  );

  return challenge;
}

// ==================================================
// DESKTOP PROOF MESSAGE
// ==================================================

function createWebDesktopProofMessage(
  proof:
    DesktopProofRequest
): string {
  return JSON.stringify({
    type:
      'keyless-desktop-auth-proof-v1',

    proofId:
      proof.proofId,

    challenge:
      proof.challenge,

    computerDeviceId:
      proof.computerDeviceId,

    computerPublicKey:
      proof.computerPublicKey,

    appId:
      proof.appId,

    appName:
      proof.appName,

    origin:
      proof.origin,
  });
}

// ==================================================
// CANONICAL BROWSER-AUTHENTICATED PROOF BODY
// ==================================================

function createCanonicalDesktopProofBody(
  proof:
    DesktopProofRequest
): string {
  return JSON.stringify({
    proofId:
      proof.proofId,

    challenge:
      proof.challenge,

    computerDeviceId:
      proof.computerDeviceId,

    computerPublicKey:
      proof.computerPublicKey,

    appId:
      proof.appId,

    appName:
      proof.appName,

    origin:
      proof.origin,

    expiresAt:
      proof.expiresAt,
  });
}

// ==================================================
// BROWSER REQUEST SIGNING MESSAGE
// ==================================================

function createBrowserAgentRequestMessage(
  challenge:
    BrowserChallenge,
  proof:
    DesktopProofRequest
): string {
  const canonicalBody =
    createCanonicalDesktopProofBody(
      proof
    );

  return JSON.stringify({
    type:
      'keyless-browser-agent-request-v1',

    challengeId:
      challenge.challengeId,

    nonce:
      challenge.nonce,

    clientId:
      challenge.clientId,

    origin:
      challenge.origin,

    method:
      'POST',

    path:
      '/sign-desktop-proof',

    bodySha256:
      sha256Base64Url(
        canonicalBody
      ),
  });
}

// ==================================================
// VALIDATE PROOF
// ==================================================

function validateDesktopProof(
  body: unknown
):
  | {
      ok: true;
      proof: DesktopProofRequest;
    }
  | {
      ok: false;
      error: string;
    } {
  if (
    typeof body !==
      'object' ||
    body ===
      null
  ) {
    return {
      ok: false,
      error:
        'Invalid request body.',
    };
  }

  const candidate =
    body as Partial<
      DesktopProofRequest
    >;

  const requiredStrings = [
    candidate.proofId,
    candidate.challenge,
    candidate.computerDeviceId,
    candidate.computerPublicKey,
    candidate.appId,
    candidate.appName,
    candidate.origin,
  ];

  if (
    requiredStrings.some(
      (value) =>
        typeof value !==
          'string' ||
        value.length ===
          0
    )
  ) {
    return {
      ok: false,
      error:
        'Desktop proof context is incomplete.',
    };
  }

  if (
    typeof candidate.expiresAt !==
      'number' ||
    !Number.isFinite(
      candidate.expiresAt
    )
  ) {
    return {
      ok: false,
      error:
        'Desktop proof expiry is invalid.',
    };
  }

  const identity =
    getDesktopIdentity();

  if (
    candidate.computerDeviceId !==
    identity.deviceId
  ) {
    return {
      ok: false,
      error:
        'Desktop proof is for a different computer.',
    };
  }

  if (
    candidate.computerPublicKey !==
    identity.publicKey
  ) {
    return {
      ok: false,
      error:
        'Desktop proof contains a different computer public key.',
    };
  }

  if (
    candidate.appId !==
    WEB_APP_ID
  ) {
    return {
      ok: false,
      error:
        'Desktop agent rejected an unexpected application ID.',
    };
  }

  if (
    candidate.appName !==
    WEB_APP_NAME
  ) {
    return {
      ok: false,
      error:
        'Desktop agent rejected an unexpected application name.',
    };
  }

  if (
    candidate.origin !==
    ALLOWED_BROWSER_ORIGIN
  ) {
    return {
      ok: false,
      error:
        'Desktop agent rejected an unexpected web origin.',
    };
  }

  const now =
    Date.now();

  if (
    candidate.expiresAt <=
    now
  ) {
    return {
      ok: false,
      error:
        'Desktop proof has expired.',
    };
  }

  /*
   * Desktop proofs currently live for about 60 seconds.
   *
   * Reject obviously unreasonable expiry values rather
   * than blindly signing caller-provided context.
   */
  if (
    candidate.expiresAt >
    now +
      2 * 60 * 1000
  ) {
    return {
      ok: false,
      error:
        'Desktop proof expiry is outside the allowed window.',
    };
  }

  return {
    ok: true,

    proof: {
      proofId:
        candidate.proofId!,

      challenge:
        candidate.challenge!,

      computerDeviceId:
        candidate.computerDeviceId!,

      computerPublicKey:
        candidate.computerPublicKey!,

      appId:
        candidate.appId!,

      appName:
        candidate.appName!,

      origin:
        candidate.origin!,

      expiresAt:
        candidate.expiresAt,
    },
  };
}

// ==================================================
// AUTHENTICATE BROWSER CLIENT FOR SIGNING
// ==================================================

function authenticateBrowserSigningRequest(
  req: IncomingMessage,
  proof:
    DesktopProofRequest
):
  | {
      ok: true;
      challenge:
        BrowserChallenge;
    }
  | {
      ok: false;
      statusCode: number;
      error: string;
    } {
  const clientId =
    getSingleHeader(
      req,
      'x-keyless-client-id'
    );

  if (!clientId) {
    return {
      ok:
        false,

      statusCode:
        401,

      error:
        'Authenticated browser proof is required.',
    };
  }

  const client =
    loadBrowserClients().find(
      (record) =>
        safeStringEquals(
          record.clientId,
          clientId
        )
    ) ?? null;

  if (!client) {
    return {
      ok:
        false,

      statusCode:
        403,

      error:
        'Browser client is not registered with this Keyless desktop agent.',
    };
  }

  const challengeId =
    getSingleHeader(
      req,
      'x-keyless-challenge-id'
    );

  const browserSignature =
    getSingleHeader(
      req,
      'x-keyless-browser-signature'
    );

  if (
    !clientId ||
    !challengeId ||
    !browserSignature
  ) {
    return {
      ok:
        false,

      statusCode:
        401,

      error:
        'Authenticated browser proof is required.',
    };
  }

  if (
    !safeStringEquals(
      clientId,
      client.clientId
    )
  ) {
    return {
      ok:
        false,

      statusCode:
        403,

      error:
        'Browser client is not registered with this Keyless desktop agent.',
    };
  }

  cleanupBrowserChallenges();

  const challenge =
    browserChallenges.get(
      challengeId
    );

  if (!challenge) {
    return {
      ok:
        false,

      statusCode:
        401,

      error:
        'Browser authentication challenge is missing or expired.',
    };
  }

  if (
    challenge.status !==
      'pending'
  ) {
    return {
      ok:
        false,

      statusCode:
        409,

      error:
        'Browser authentication challenge has already been consumed.',
    };
  }

  if (
    Date.now() >=
    challenge.expiresAt
  ) {
    browserChallenges.delete(
      challenge.challengeId
    );

    return {
      ok:
        false,

      statusCode:
        410,

      error:
        'Browser authentication challenge expired.',
    };
  }

  if (
    challenge.clientId !==
      client.clientId ||
    challenge.origin !==
      client.origin ||
    challenge.origin !==
      ALLOWED_BROWSER_ORIGIN ||
    req.headers.origin !==
      client.origin
  ) {
    return {
      ok:
        false,

      statusCode:
        403,

      error:
        'Browser authentication context does not match the registered client.',
    };
  }

  const message =
    createBrowserAgentRequestMessage(
      challenge,
      proof
    );

  const signatureValid =
    verifyBrowserSignature(
      client.publicKeyJwk,
      message,
      browserSignature
    );

  if (
    !signatureValid
  ) {
    return {
      ok:
        false,

      statusCode:
        401,

      error:
        'Browser client signature is invalid.',
    };
  }

  /*
   * Consume BEFORE using the desktop private key.
   *
   * Because this server handles JS callbacks on one
   * event loop, changing the state synchronously here
   * prevents two simultaneous requests from redeeming
   * the same browser challenge.
   */
  challenge.status =
    'used';

  challenge.usedAt =
    Date.now();

  return {
    ok:
      true,

    challenge,
  };
}

// ==================================================
// SIGN DESKTOP PROOF
// ==================================================

function signDesktopProof(
  proof:
    DesktopProofRequest
): string {
  if (
    !fs.existsSync(
      DESKTOP_PRIVATE_KEY_PATH
    )
  ) {
    throw new Error(
      'Desktop private key was not found.'
    );
  }

  const privateKeyPem =
    fs.readFileSync(
      DESKTOP_PRIVATE_KEY_PATH,
      'utf8'
    );

  const message =
    createWebDesktopProofMessage(
      proof
    );

  const signature =
    sign(
      null,

      Buffer.from(
        message,
        'utf8'
      ),

      privateKeyPem
    );

  return signature.toString(
    'base64'
  );
}

// ==================================================
// REQUEST HANDLER
// ==================================================

async function handleRequest(
  req: IncomingMessage,
  res: ServerResponse
) {
  try {
    if(req.url==='/recovery-status'&&req.method==='POST'){
      res.setHeader('Cache-Control','no-store');
      if(req.headers.origin||!['127.0.0.1:4100','localhost:4100'].includes(req.headers.host||'')||!/^application\/json(?:;|$)/i.test(req.headers['content-type']||'')){
        res.writeHead(403,{'Content-Type':'application/json'});res.end(JSON.stringify({error:'Local relay required'}));return;
      }
      try{
        const {signRecoveryStatus}=require('../../tools/enrollment/shared/recovery-status.cjs');
        const result=signRecoveryStatus(path.resolve(process.cwd(),'..'),await readJsonBody(req));
        res.writeHead(200,{'Content-Type':'application/json'});res.end(JSON.stringify(result));
      }catch{res.writeHead(503,{'Content-Type':'application/json'});res.end(JSON.stringify({error:'Recovery status unavailable'}));}
      return;
    }
    // ------------------------------------------------
    // PREFLIGHT
    // ------------------------------------------------

    if (
      req.method ===
      'OPTIONS'
    ) {
      if (
        !browserOriginIsAllowed(
          req
        )
      ) {
        return sendJson(
          req,
          res,
          403,
          {
            error:
              'Browser origin is not allowed.',
          }
        );
      }

      setCorsHeaders(
        req,
        res
      );

      res.statusCode =
        204;

      return res.end();
    }

    // ------------------------------------------------
    // HEALTH
    // ------------------------------------------------

    if (
      req.method ===
        'GET' &&
      req.url ===
        '/health'
    ) {
      return sendJson(
        req,
        res,
        200,
        {
          status:
            'ok',

          service:
            'Keyless Desktop Agent',
        }
      );
    }

    // ------------------------------------------------
    // ALL BROWSER API ROUTES REQUIRE ALLOWED ORIGIN
    // ------------------------------------------------

    if (
      !browserOriginIsAllowed(
        req
      )
    ) {
      return sendJson(
        req,
        res,
        403,
        {
          error:
            'Browser origin is not allowed to access the Keyless desktop agent.',
        }
      );
    }

    // ------------------------------------------------
    // PUBLIC DESKTOP IDENTITY
    // ------------------------------------------------

    if (
      req.method ===
        'GET' &&
      req.url ===
        '/identity'
    ) {
      const identity =
        getDesktopIdentity();

      return sendJson(
        req,
        res,
        200,
        {
          computerDeviceId:
            identity.deviceId,

          computerName:
            identity.deviceName,

          computerPublicKey:
            identity.publicKey,
        }
      );
    }

    // ------------------------------------------------
    // BROWSER CLIENT STATUS
    // ------------------------------------------------

    if (
      req.method ===
        'GET' &&
      req.url ===
        '/browser/status'
    ) {
      const clients =
        loadBrowserClients();

      if (!clients.length) {
        const bootstrap =
          ensureBrowserBootstrap();

        return sendJson(
          req,
          res,
          200,
          {
            registered:
              false,

            bootstrapRequired:
              true,

            bootstrapExpiresAt:
              bootstrap.expiresAt,
          }
        );
      }

      const client =
        clients[clients.length - 1];

      return sendJson(
        req,
        res,
        200,
        {
          registered:
            true,

          clientId:
            client.clientId,

          origin:
            client.origin,

          registeredAt:
            client.registeredAt,

          totalClients:
            clients.length,
        }
      );
    }

    // ------------------------------------------------
    // REGISTER ONE BROWSER CLIENT
    // ------------------------------------------------
    //
    // Prototype bootstrap:
    //
    // 1. desktop agent prints an 8-digit one-time code
    // 2. the real browser creates a non-exportable P-256
    //    private key
    // 3. browser signs the registration context
    // 4. browser submits public key + bootstrap code
    // 5. agent verifies proof of private-key possession
    //
    // The private browser key never leaves the browser.
    // ------------------------------------------------

    if (
      req.method ===
        'POST' &&
      req.url ===
        '/browser/register'
    ) {
      // Enrollment remains locked once any browser has been registered.
      if (loadBrowserClients().length) {
        return sendJson(req, res, 409, {
          error: 'A browser client is already registered with this Keyless desktop agent.',
        });
      }

      const body =
        await readJsonBody(
          req
        );

      const validation =
        validateBrowserRegistration(
          body
        );

      if (
        !validation.ok
      ) {
        return sendJson(
          req,
          res,
          400,
          {
            error:
              validation.error,
          }
        );
      }

      const bootstrap =
        ensureBrowserBootstrap();

      if (
        Date.now() >=
        bootstrap.expiresAt
      ) {
        return sendJson(
          req,
          res,
          410,
          {
            error:
              'Browser bootstrap code expired. Restart the desktop agent to create a new one.',
          }
        );
      }

      // Share one attempt budget across all callers for this printed code.
      // Reserve synchronously before comparison/verification so parallel
      // requests cannot exceed the budget. Only agent restart resets it.
      if (bootstrap.attempts >= MAX_BROWSER_BOOTSTRAP_ATTEMPTS) {
        return sendJson(req, res, 429, {
          error: 'Browser setup attempt limit reached. Restart the desktop agent to create a new code.',
        });
      }
      bootstrap.attempts += 1;

      if (
        !safeStringEquals(
          validation.request.bootstrapCode,
          bootstrap.code
        )
      ) {
        return sendJson(
          req,
          res,
          401,
          {
            error:
              'Browser bootstrap code is invalid.',
          }
        );
      }

      const registrationMessage =
        createBrowserRegistrationMessage(
          validation.request
        );

      const registrationSignatureValid =
        verifyBrowserSignature(
          validation.request.publicKeyJwk,
          registrationMessage,
          validation.request.signature
        );

      if (
        !registrationSignatureValid
      ) {
        return sendJson(
          req,
          res,
          401,
          {
            error:
              'Browser registration signature is invalid.',
          }
        );
      }

      const record:
        BrowserClientRecord = {
          version:
            1,

          clientId:
            validation.request.clientId,

          origin:
            ALLOWED_BROWSER_ORIGIN,

          publicKeyJwk:
            validation.request.publicKeyJwk,

          registeredAt:
            Date.now(),
        };

      const clients =
        loadBrowserClients();

      if (
        clients.some(
          (client) =>
            client.clientId ===
            record.clientId
        )
      ) {
        return sendJson(
          req,
          res,
          409,
          {
            error:
              'This browser client is already registered with this Keyless desktop agent.',
          }
        );
      }

      saveBrowserClient(
        record
      );

      browserBootstrap =
        null;

      console.log('');
      console.log(
        '✓ Keyless browser client registered'
      );

      console.log(
        `Client ID: ${record.clientId}`
      );

      console.log(
        `Origin: ${record.origin}`
      );

      console.log(
        'Browser private key remains inside the browser.'
      );

      console.log('');

      return sendJson(
        req,
        res,
        200,
        {
          status:
            'registered',

          clientId:
            record.clientId,

          origin:
            record.origin,

          registeredAt:
            record.registeredAt,
        }
      );
    }

    // ------------------------------------------------
    // CREATE ONE-TIME BROWSER AUTH CHALLENGE
    // ------------------------------------------------
    //
    // Asking for a challenge is not enough to sign.
    //
    // The caller must prove possession of the browser
    // private key when redeeming this challenge.
    // ------------------------------------------------

    if (
      req.method ===
        'POST' &&
      req.url ===
        '/browser/challenge'
    ) {
      const body =
        await readJsonBody(
          req
        );

      const validation = validateBrowserChallengeRequest(body);
      if (!validation.ok) {
        return sendJson(req, res, 400, { error: validation.error });
      }
      const clients = loadBrowserClients();
      if (!clients.length) {
        return sendJson(req, res, 428, {
          error: 'No authenticated browser client is registered with this Keyless desktop agent.',
        });
      }
      const client = clients.find(record =>
        safeStringEquals(record.clientId, validation.request.clientId));
      if (!client) {
        return sendJson(req, res, 403, {
          error: 'Browser client is not registered with this Keyless desktop agent.',
        });
      }

      let challenge:
        BrowserChallenge;

      try {
        challenge =
          createBrowserChallenge(
            client
          );
      } catch (
        error
      ) {
        return sendJson(
          req,
          res,
          429,
          {
            error:
              error instanceof Error
                ? error.message
                : 'Could not create browser challenge.',
          }
        );
      }

      return sendJson(
        req,
        res,
        200,
        {
          challengeId:
            challenge.challengeId,

          nonce:
            challenge.nonce,

          clientId:
            challenge.clientId,

          origin:
            challenge.origin,

          createdAt:
            challenge.createdAt,

          expiresAt:
            challenge.expiresAt,
        }
      );
    }

    // ------------------------------------------------
    // SIGN ONE-TIME DESKTOP PROOF
    // ------------------------------------------------
    //
    // SECURITY CHANGE:
    //
    // Origin is still checked, but Origin ALONE is no
    // longer accepted as caller authentication.
    //
    // The request must also contain a signature from
    // the previously registered browser client's
    // non-exportable private key over:
    //
    //   browser challenge
    //   browser client ID
    //   exact origin
    //   method
    //   path
    //   hash of exact desktop proof context
    //
    // The one-time browser challenge is consumed before
    // the desktop private key is used.
    // ------------------------------------------------

    if (
      req.method ===
        'POST' &&
      req.url ===
        '/sign-desktop-proof'
    ) {
      const body =
        await readJsonBody(
          req
        );

      const validation =
        validateDesktopProof(
          body
        );

      if (
        !validation.ok
      ) {
        return sendJson(
          req,
          res,
          400,
          {
            error:
              validation.error,
          }
        );
      }

      const browserAuthentication =
        authenticateBrowserSigningRequest(
          req,
          validation.proof
        );

      if (
        !browserAuthentication.ok
      ) {
        return sendJson(
          req,
          res,
          browserAuthentication.statusCode,
          {
            error:
              browserAuthentication.error,
          }
        );
      }

      const signature =
        signDesktopProof(
          validation.proof
        );

      console.log('');
      console.log(
        'Keyless web desktop proof signed'
      );

      console.log(
        `App: ${validation.proof.appName}`
      );

      console.log(
        `Origin: ${validation.proof.origin}`
      );

      console.log(
        `Proof ID: ${validation.proof.proofId}`
      );

      console.log(
        `Browser client: ${browserAuthentication.challenge.clientId}`
      );

      console.log(
        '✓ Authenticated browser client proved private-key possession'
      );

      console.log(
        '✓ One-time browser challenge consumed'
      );

      console.log(
        '✓ Desktop private-key proof created'
      );

      console.log('');

      return sendJson(
        req,
        res,
        200,
        {
          proofId:
            validation.proof.proofId,

          signature,
        }
      );
    }

    // ------------------------------------------------
    // NOT FOUND
    // ------------------------------------------------

    return sendJson(
      req,
      res,
      404,
      {
        error:
          'Not found.',
      }
    );
  } catch (error) {
    console.error('');
    console.error(
      'Keyless Desktop Agent error'
    );

    if (
      error instanceof Error
    ) {
      console.error(
        error.message
      );
    } else {
      console.error(
        error
      );
    }

    console.error('');

    return sendJson(
      req,
      res,
      500,
      {
        error:
          'Keyless Desktop Agent failed to process the request.',
      }
    );
  }
}

// ==================================================
// START
// ==================================================

const server =
  createServer(
    (
      req,
      res
    ) => {
      void handleRequest(
        req,
        res
      );
    }
  );

server.listen(
  AGENT_PORT,
  AGENT_HOST,
  () => {
    const identity =
      getDesktopIdentity();

    const browserClient =
      loadBrowserClient();

    console.log('');
    console.log(
      'Keyless Desktop Agent running'
    );

    console.log(
      `http://${AGENT_HOST}:${AGENT_PORT}`
    );

    console.log('');

    console.log(
      `Computer: ${identity.deviceName}`
    );

    console.log(
      `Allowed browser origin: ${ALLOWED_BROWSER_ORIGIN}`
    );

    console.log('');

    if (
      browserClient
    ) {
      console.log(
        'Authenticated browser client: registered'
      );

      console.log(
        `Browser Client ID: ${browserClient.clientId}`
      );

      console.log('');
    } else {
      const bootstrap =
        ensureBrowserBootstrap();

      console.log(
        'No authenticated browser client is registered yet.'
      );

      console.log('');
      console.log(
        'ONE-TIME BROWSER SETUP CODE'
      );

      console.log(
        bootstrap.code
      );

      console.log('');

      console.log(
        'This code expires in 10 minutes and allows up to 5 setup attempts. Restart the agent if setup is locked.'
      );

      console.log('');
    }

    console.log(
      'Desktop private key remains local.'
    );

    console.log('');
  }
);
