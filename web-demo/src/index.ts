import express from 'express';
import fs from 'node:fs';
import path from 'node:path';

import {
  randomBytes,
  createPublicKey,
  verify,
} from 'node:crypto';

import {
  WEB_APP_ID,
  WEB_APP_NAME,
  WEB_APP_ORIGIN,
  signWebAppProof,
} from './app-identity';

// ==================================================
// CONFIG
// ==================================================

const app =
  express();

const PORT =
  4000;

const KEYLESS_SERVER =
  'http://localhost:3000';

const WEB_SESSION_COOKIE =
  'keyless_web_demo_session';

const WEB_SESSION_TTL_MS =
  60 * 60 * 1000;

// ==================================================
// TYPES
// ==================================================

type AppProofResponse = {
  appProofId: string;
  challenge: string;

  appId: string;
  appName: string;

  origin:
    | string
    | null;

  computerDeviceId: string;
  computerName: string;
  computerPublicKey: string;

  createdAt: number;
  expiresAt: number;

  status:
    | 'pending'
    | 'used'
    | 'expired';
};

type DesktopProofResponse = {
  proofId: string;
  challenge: string;

  computerDeviceId: string;
  computerName: string;
  computerPublicKey: string;

  appId: string;
  appName: string;

  origin:
    | string
    | null;

  createdAt: number;
  expiresAt: number;

  status:
    | 'pending'
    | 'used'
    | 'expired';
};


type AuthSessionResponse = {
  approvalSignature?: string | null;
  authId: string;
  challenge: string;

  credentialId: string;

  computerDeviceId: string;
  computerName: string;
  computerPublicKey: string;

  appId: string;
  appName: string;

  origin:
    | string
    | null;

  createdAt: number;
  expiresAt: number;

  status:
    | 'pending'
    | 'approved'
    | 'denied'
    | 'expired';

  approvedAt:
    | number
    | null;
};


type BrowserBinding = {
  publicKey: ReturnType<typeof createPublicKey>;
  cookie: string;
  expiresAt: number;
};
const pendingBrowserBindings = new Map<string, BrowserBinding>();
const BROWSER_BINDING_COOKIE = 'keyless_signin_browser';

function browserPublicKey(value: any): ReturnType<typeof createPublicKey> {
  if (!value || value.kty !== 'EC' || value.crv !== 'P-256' ||
      typeof value.x !== 'string' || typeof value.y !== 'string' || 'd' in value) {
    throw new Error('A public P-256 browser key is required.');
  }
  return createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: value.x, y: value.y }, format: 'jwk' });
}

function verifyBrowserRedemption(transaction: PendingWebTransaction, signature: unknown): boolean {
  try {
    if (typeof signature !== 'string' || transaction.expiresAt <= Date.now()) return false;
    const bytes = Buffer.from(signature, 'base64');
    if (bytes.length !== 64 || bytes.toString('base64') !== signature) return false;
    const message = JSON.stringify({ type: 'keyless-web-redemption-v1',
      transactionId: transaction.transactionId, nonce: transaction.browserNonce,
      origin: WEB_APP_ORIGIN, method: 'POST', path: '/api/keyless/status' });
    return verify('sha256', Buffer.from(message),
      { key: transaction.browserBinding.publicKey, dsaEncoding: 'ieee-p1363' }, bytes);
  } catch { return false; }
}

type PendingWebTransaction = {
  verifiedPhonePublicKey?: string;
  browserBinding: BrowserBinding;
  browserNonce: string;
  challenge: string;
  transactionId: string;

  authId: string;
  credentialId: string;

  computerDeviceId: string;
  computerName: string;
  computerPublicKey: string;

  appId: string;
  appName: string;
  origin: string;

  createdAt: number;
  expiresAt: number;

  status:
    | 'pending'
    | 'consumed';

  webSessionId:
    | string
    | null;
};

type WebDemoSession = {
  sessionId: string;
  credentialId: string;
  phonePublicKey: string;

  appId: string;
  appName: string;
  origin: string;

  computerDeviceId: string;
  computerName: string;

  authenticatedAt: number;
  expiresAt: number;
};

const pendingWebTransactions =
  new Map<
    string,
    PendingWebTransaction
  >();

const webDemoSessions =
  new Map<
    string,
    WebDemoSession
  >();

// ==================================================
// MIDDLEWARE
// ==================================================

app.use(
  express.json()
);

// ==================================================
// HELPERS
// ==================================================

function isValidBrowserOrigin(
  origin:
    | string
    | undefined
): boolean {
  return (
    origin ===
    WEB_APP_ORIGIN
  );
}

async function readResponseBody(
  response: Response
): Promise<string> {
  try {
    return await response.text();
  } catch {
    return '';
  }
}


// Provision this PUBLIC-key trust file independently of the Keyless database.
// Never auto-create, refresh, or repair pins from database/API responses.
function loadTrustedPhoneKeys(): Map<string, ReturnType<typeof createPublicKey>> {
  const testDirectory = process.env?.KEYLESS_TEST_PHONE_TRUST_DIRECTORY;
  if (process.env?.KEYLESS_ISOLATED_SIGNIN_TEST === '1' && !testDirectory) {
    throw new Error('Isolated sign-in test mode requires its temporary trust directory.');
  }
  if (testDirectory && (process.env?.KEYLESS_ISOLATED_SIGNIN_TEST !== '1' || !path.isAbsolute(testDirectory))) {
    throw new Error('Temporary phone trust requires explicit isolated sign-in test mode and an absolute directory.');
  }
  const filename = path.join(testDirectory || path.join(process.cwd(), '.keyless'), 'trusted-phone-keys.json');
  const document = JSON.parse(fs.readFileSync(filename, 'utf8'));
  if (document.version !== 1 || !Array.isArray(document.credentials) || !document.credentials.length) {
    throw new Error('A provisioned trusted-phone-keys.json file is required.');
  }
  if (document.revoked !== undefined && (!Array.isArray(document.revoked) || document.revoked.some((p: any) => !p || typeof p.credentialId !== 'string' || typeof p.publicKey !== 'string'))) throw new Error('Invalid revocation records.');
  const keys = new Map<string, ReturnType<typeof createPublicKey>>();
  for (const entry of document.credentials) {
    if (
      typeof entry.credentialId !== 'string' || !entry.credentialId || keys.has(entry.credentialId) ||
      typeof entry.publicKey !== 'string'
    ) {
      throw new Error('Invalid or duplicate trusted phone credential.');
    }
    const raw = Buffer.from(entry.publicKey, 'base64');
    if (raw.length !== 32 || raw.toString('base64') !== entry.publicKey) {
      throw new Error('Trusted phone key must be a canonical base64 Ed25519 public key.');
    }
    const key = createPublicKey({
      key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), raw]),
      format: 'der', type: 'spki',
    });
    if (!(document.revoked || []).some((p: any) => p.credentialId === entry.credentialId || p.publicKey === entry.publicKey)) keys.set(entry.credentialId, key);
  }
  return keys;
}

// Validate provisioning at startup; every authorization reads the current pins.
loadTrustedPhoneKeys();

function isWebSessionTrusted(session: WebDemoSession): boolean {
  try {
    const key = loadTrustedPhoneKeys().get(session.credentialId);
    if (key && key.export({ format: 'der', type: 'spki' }).toString('base64') === session.phonePublicKey) return true;
  } catch { /* Missing or malformed trust fails closed. */ }
  webDemoSessions.delete(session.sessionId);
  return false;
}

function verifyPinnedPhoneApproval(transaction: PendingWebTransaction, signature: unknown): boolean {
  delete transaction.verifiedPhonePublicKey;
  try {
    const key = loadTrustedPhoneKeys().get(transaction.credentialId);
    if (!key || typeof signature !== 'string' || transaction.expiresAt <= Date.now()) return false;
    const bytes = Buffer.from(signature, 'base64');
    if (bytes.length !== 64 || bytes.toString('base64') !== signature) return false;
    // Byte-for-byte compatible with the current phone's web approval message.
    const message = JSON.stringify({
      type: 'keyless-auth-v1',
      authId: transaction.authId,
      challenge: transaction.challenge,
      computerDeviceId: transaction.computerDeviceId,
      computerPublicKey: transaction.computerPublicKey,
      appId: transaction.appId,
      appName: transaction.appName,
      origin: transaction.origin,
    });
    const valid = verify(null, Buffer.from(message, 'utf8'), key, bytes);
    if (valid) transaction.verifiedPhonePublicKey = key.export({ format: 'der', type: 'spki' }).toString('base64');
    return valid;
  } catch {
    return false;
  }
}


function createOpaqueToken(): string {
  return randomBytes(
    32
  ).toString(
    'base64url'
  );
}

function readCookie(
  cookieHeader:
    | string
    | undefined,
  name: string
):
  | string
  | null {
  if (!cookieHeader) {
    return null;
  }

  const cookies =
    cookieHeader.split(';');

  for (const cookie of cookies) {
    const separatorIndex =
      cookie.indexOf('=');

    if (separatorIndex === -1) {
      continue;
    }

    const cookieName =
      cookie
        .slice(
          0,
          separatorIndex
        )
        .trim();

    if (cookieName !== name) {
      continue;
    }

    return decodeURIComponent(
      cookie
        .slice(
          separatorIndex + 1
        )
        .trim()
    );
  }

  return null;
}

function buildWebSessionCookie(
  sessionId: string
): string {
  const maxAgeSeconds =
    Math.floor(
      WEB_SESSION_TTL_MS /
        1000
    );

  /*
   * Prototype localhost cookie.
   *
   * Production must use HTTPS and add:
   *   Secure
   */
  return [
    `${WEB_SESSION_COOKIE}=${encodeURIComponent(sessionId)}`,
    'HttpOnly',
    'SameSite=Strict',
    'Path=/',
    `Max-Age=${maxAgeSeconds}`,
  ].join('; ');
}

function buildExpiredWebSessionCookie(): string {
  return [
    `${WEB_SESSION_COOKIE}=`,
    'HttpOnly',
    'SameSite=Strict',
    'Path=/',
    'Max-Age=0',
  ].join('; ');
}

// ==================================================
// HEALTH
// ==================================================

app.get(
  '/health',
  (_req, res) => {
    res.json({
      status:
        'ok',

      service:
        'Keyless Web Demo',

      appId:
        WEB_APP_ID,

      appName:
        WEB_APP_NAME,

      origin:
        WEB_APP_ORIGIN,
    });
  }
);

// ==================================================
// START KEYLESS WEB SIGN-IN
// ==================================================

app.post(
  '/api/keyless/start',
  async (
    req,
    res
  ) => {
    try {
      // ------------------------------------------------
      // VERIFY BROWSER ORIGIN
      // ------------------------------------------------

      const browserOrigin =
        req.get(
          'origin'
        );

      if (
        !isValidBrowserOrigin(
          browserOrigin
        )
      ) {
        return res
          .status(403)
          .json({
            error:
              'Browser origin is not allowed to start this Keyless sign-in',
          });
      }

      // ------------------------------------------------
      // READ DESKTOP PUBLIC IDENTITY
      // ------------------------------------------------

      const {
        computerDeviceId,
        computerPublicKey,
      } =
        req.body ?? {};
      let bindingKey: ReturnType<typeof createPublicKey>;
      try { bindingKey = browserPublicKey(req.body?.browserPublicKey); }
      catch { return res.status(400).json({ error: 'A public P-256 browser key is required.' }); }


      if (
        typeof computerDeviceId !==
          'string' ||
        !computerDeviceId ||
        typeof computerPublicKey !==
          'string' ||
        !computerPublicKey
      ) {
        return res
          .status(400)
          .json({
            error:
              'computerDeviceId and computerPublicKey are required',
          });
      }

      console.log('');
      console.log(
        'Browser requested Keyless sign-in'
      );

      console.log(
        `Origin: ${browserOrigin}`
      );

      console.log(
        `App: ${WEB_APP_NAME}`
      );

      // ------------------------------------------------
      // ASK KEYLESS FOR WEB APP CHALLENGE
      // ------------------------------------------------

      const appProofStartResponse =
        await fetch(
          `${KEYLESS_SERVER}/auth/app-proof/start`,
          {
            method:
              'POST',

            headers: {
              'Content-Type':
                'application/json',
            },

            body:
              JSON.stringify({
                computerDeviceId,
                computerPublicKey,

                appId:
                  WEB_APP_ID,

                origin:
                  WEB_APP_ORIGIN,
              }),
          }
        );

      const appProofStartBody =
        await readResponseBody(
          appProofStartResponse
        );

      if (
        !appProofStartResponse.ok
      ) {
        console.log(
          'Keyless rejected web application challenge request'
        );

        console.log(
          appProofStartBody
        );

        return res
          .status(
            appProofStartResponse.status
          )
          .type(
            'application/json'
          )
          .send(
            appProofStartBody
          );
      }

      const appProof =
        JSON.parse(
          appProofStartBody
        ) as AppProofResponse;

      // ------------------------------------------------
      // VERIFY SERVER-RETURNED CONTEXT
      // ------------------------------------------------

      if (
        appProof.appId !==
        WEB_APP_ID
      ) {
        throw new Error(
          'Keyless returned the wrong application ID.'
        );
      }

      if (
        appProof.appName !==
        WEB_APP_NAME
      ) {
        throw new Error(
          'Keyless returned the wrong application name.'
        );
      }

      if (
        appProof.origin !==
        WEB_APP_ORIGIN
      ) {
        throw new Error(
          'Keyless returned the wrong registered origin.'
        );
      }

      if (
        appProof.computerDeviceId !==
        computerDeviceId
      ) {
        throw new Error(
          'Keyless returned the wrong computer device ID.'
        );
      }

      if (
        appProof.computerPublicKey !==
        computerPublicKey
      ) {
        throw new Error(
          'Keyless returned the wrong computer public key.'
        );
      }

      console.log(
        '✓ Web application challenge received'
      );

      console.log(
        `App Proof ID: ${appProof.appProofId}`
      );

      // ------------------------------------------------
      // SIGN USING WEB BACKEND PRIVATE KEY
      // ------------------------------------------------

      const signedProof =
        signWebAppProof({
          proofId:
            appProof.appProofId,

          challenge:
            appProof.challenge,

          appId:
            appProof.appId,

          computerDeviceId:
            appProof.computerDeviceId,

          computerPublicKey:
            appProof.computerPublicKey,

          origin:
            WEB_APP_ORIGIN,
        });

      console.log(
        '✓ Web Demo challenge signed'
      );

      // ------------------------------------------------
      // SEND WEB APP PRIVATE-KEY PROOF
      // ------------------------------------------------

      const appProofVerifyResponse =
        await fetch(
          `${KEYLESS_SERVER}/auth/proof/start`,
          {
            method:
              'POST',

            headers: {
              'Content-Type':
                'application/json',
            },

            body:
              JSON.stringify({
                appProofId:
                  appProof.appProofId,

                appSignature:
                  signedProof.signature,
              }),
          }
        );

      const appProofVerifyBody =
        await readResponseBody(
          appProofVerifyResponse
        );

      if (
        !appProofVerifyResponse.ok
      ) {
        console.log(
          'Keyless rejected Web Demo private-key proof'
        );

        console.log(
          appProofVerifyBody
        );

        return res
          .status(
            appProofVerifyResponse.status
          )
          .type(
            'application/json'
          )
          .send(
            appProofVerifyBody
          );
      }

      const desktopProof =
        JSON.parse(
          appProofVerifyBody
        ) as DesktopProofResponse;

      // ------------------------------------------------
      // VERIFY DESKTOP PROOF CONTEXT
      // ------------------------------------------------

      if (
        desktopProof.appId !==
        WEB_APP_ID
      ) {
        throw new Error(
          'Desktop challenge contains the wrong application ID.'
        );
      }

      if (
        desktopProof.appName !==
        WEB_APP_NAME
      ) {
        throw new Error(
          'Desktop challenge contains the wrong application name.'
        );
      }

      if (
        desktopProof.origin !==
        WEB_APP_ORIGIN
      ) {
        throw new Error(
          'Desktop challenge lost its web-origin binding.'
        );
      }

      if (
        desktopProof.computerDeviceId !==
        computerDeviceId
      ) {
        throw new Error(
          'Desktop challenge contains the wrong computer device ID.'
        );
      }

      if (
        desktopProof.computerPublicKey !==
        computerPublicKey
      ) {
        throw new Error(
          'Desktop challenge contains the wrong computer public key.'
        );
      }

      console.log(
        '✓ Web Demo private-key possession accepted'
      );

      console.log(
        `Desktop Proof ID: ${desktopProof.proofId}`
      );

      console.log(
        `Bound origin: ${desktopProof.origin}`
      );

      console.log('');

      // ------------------------------------------------
      // RETURN THE ONE-TIME DESKTOP CHALLENGE
      // ------------------------------------------------

      if (!Number.isFinite(desktopProof.expiresAt) || desktopProof.expiresAt <= Date.now()) {
        throw new Error('Desktop challenge expired.');
      }
      for (const [id, binding] of pendingBrowserBindings) {
        if (binding.expiresAt <= Date.now()) pendingBrowserBindings.delete(id);
      }
      const browserCookie = createOpaqueToken();
      pendingBrowserBindings.set(desktopProof.proofId, {
        publicKey: bindingKey, cookie: browserCookie, expiresAt: desktopProof.expiresAt,
      });
      res.setHeader('Set-Cookie', BROWSER_BINDING_COOKIE + '=' + browserCookie +
        '; HttpOnly; SameSite=Strict; Path=/; Max-Age=300');
      return res.json({
        status:
          'desktop-proof-required',

        proofId:
          desktopProof.proofId,

        challenge:
          desktopProof.challenge,

        computerDeviceId:
          desktopProof.computerDeviceId,

        computerName:
          desktopProof.computerName,

        computerPublicKey:
          desktopProof.computerPublicKey,

        appId:
          desktopProof.appId,

        appName:
          desktopProof.appName,

        origin:
          desktopProof.origin,

        createdAt:
          desktopProof.createdAt,

        expiresAt:
          desktopProof.expiresAt,
      });
    } catch (error) {
      console.error('');
      console.error(
        'Web Keyless sign-in start failed'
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

      return res
        .status(500)
        .json({
          error:
            'Unable to start Keyless web sign-in',
        });
    }
  }
);

// ==================================================
// CONTINUE KEYLESS WEB SIGN-IN
// ==================================================
//
// The browser has already:
//   1. obtained the public desktop identity
//   2. asked this backend to authenticate Web Demo
//   3. received a one-time desktop challenge
//   4. asked the local desktop agent to sign it
//
// This route forwards only the one-time proof ID and
// signature to Keyless.
//
// The desktop private key never reaches this backend.
// ==================================================

app.post(
  '/api/keyless/desktop-proof',
  async (
    req,
    res
  ) => {
    try {
      const browserOrigin =
        req.get(
          'origin'
        );

      if (
        !isValidBrowserOrigin(
          browserOrigin
        )
      ) {
        return res
          .status(403)
          .json({
            error:
              'Browser origin is not allowed to continue this Keyless sign-in',
          });
      }

      const {
        proofId,
        signature,
      } =
        req.body ?? {};

      if (
        typeof proofId !==
          'string' ||
        !proofId ||
        typeof signature !==
          'string' ||
        !signature
      ) {
        return res
          .status(400)
          .json({
            error:
              'proofId and signature are required',
          });
      }

      console.log('');
      const browserBinding = pendingBrowserBindings.get(proofId);
      if (!browserBinding || browserBinding.expiresAt <= Date.now() ||
          readCookie(req.headers.cookie, BROWSER_BINDING_COOKIE) !== browserBinding.cookie) {
        return res.status(401).json({ error: 'Original sign-in browser is required.' });
      }
      // Claim synchronously before forwarding the one-time desktop proof.
      pendingBrowserBindings.delete(proofId);
      console.log(
        'Submitting desktop private-key proof to Keyless'
      );

      console.log(
        `Proof ID: ${proofId}`
      );

      const authStartResponse =
        await fetch(
          `${KEYLESS_SERVER}/auth/start`,
          {
            method:
              'POST',

            headers: {
              'Content-Type':
                'application/json',
            },

            body:
              JSON.stringify({
                proofId,
                signature,
              }),
          }
        );

      const authStartBody =
        await readResponseBody(
          authStartResponse
        );

      if (
        !authStartResponse.ok
      ) {
        console.log(
          'Keyless rejected the desktop private-key proof'
        );

        console.log(
          authStartBody
        );

        return res
          .status(
            authStartResponse.status
          )
          .type(
            'application/json'
          )
          .send(
            authStartBody
          );
      }

      const authSession =
        JSON.parse(
          authStartBody
        ) as AuthSessionResponse;

      if (
        authSession.appId !==
        WEB_APP_ID
      ) {
        throw new Error(
          'Keyless created an auth request for the wrong application ID.'
        );
      }

      if (
        authSession.appName !==
        WEB_APP_NAME
      ) {
        throw new Error(
          'Keyless created an auth request for the wrong application name.'
        );
      }

      if (
        authSession.origin !==
        WEB_APP_ORIGIN
      ) {
        throw new Error(
          'Keyless auth request lost its registered web-origin binding.'
        );
      }

      if (
        authSession.status !==
        'pending'
      ) {
        throw new Error(
          'Keyless did not create a pending authentication request.'
        );
      }

      // Unknown credentials must be enrolled out of band, never trusted from a database response.
      if (!loadTrustedPhoneKeys().has(authSession.credentialId)) {
        return res.status(403).json({ error: 'Phone credential is not pinned in this Web Demo.' });
      }
      if (
        typeof authSession.challenge !== 'string' || !authSession.challenge ||
        !Number.isFinite(authSession.expiresAt) ||
        authSession.expiresAt <= Date.now() ||
        authSession.expiresAt > Date.now() + 2 * 60 * 1000
      ) {
        return res.status(400).json({ error: 'Invalid authentication challenge or expiry.' });
      }

      const transactionId =
        createOpaqueToken();

      pendingWebTransactions.set(
        transactionId,
        {
          transactionId,
          challenge: authSession.challenge,
          browserBinding,
          browserNonce: createOpaqueToken(),

          authId:
            authSession.authId,

          credentialId:
            authSession.credentialId,

          computerDeviceId:
            authSession.computerDeviceId,

          computerName:
            authSession.computerName,

          computerPublicKey:
            authSession.computerPublicKey,

          appId:
            authSession.appId,

          appName:
            authSession.appName,

          origin:
            authSession.origin,

          createdAt:
            authSession.createdAt,

          expiresAt:
            authSession.expiresAt,

          status:
            'pending',

          webSessionId:
            null,
        }
      );

      console.log(
        '✓ Desktop private-key possession verified by Keyless'
      );

      console.log(
        '✓ Phone approval request created'
      );

      console.log(
        `Auth ID: ${authSession.authId}`
      );

      // Do not log browser transaction handles.

      console.log(
        `App: ${authSession.appName}`
      );

      console.log(
        `Origin: ${authSession.origin}`
      );

      console.log(
        `Computer: ${authSession.computerName}`
      );

      console.log('');

      /*
       * The browser receives an opaque Web Demo
       * transaction ID, not the Keyless auth ID.
       *
       * Web Demo keeps the binding server-side.
       */
      return res.json({
        status:
          'phone-approval-required',

        transactionId,
        browserNonce: pendingWebTransactions.get(transactionId)!.browserNonce,

        appId:
          authSession.appId,

        appName:
          authSession.appName,

        origin:
          authSession.origin,

        computerDeviceId:
          authSession.computerDeviceId,

        computerName:
          authSession.computerName,

        createdAt:
          authSession.createdAt,

        expiresAt:
          authSession.expiresAt,
      });
    } catch (error) {
      console.error('');
      console.error(
        'Could not create Keyless phone approval request'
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

      return res
        .status(500)
        .json({
          error:
            'Unable to create Keyless phone approval request',
        });
    }
  }
);

// ==================================================
// CHECK PHONE APPROVAL + ESTABLISH WEB SESSION
// ==================================================
//
// The browser polls this SAME-ORIGIN Web Demo route.
//
// Web Demo checks Keyless server-side. The browser
// never decides for itself that an auth request is
// approved.
//
// Once Keyless reports an origin-bound phone approval,
// Web Demo creates its own short-lived relying-party
// session and sends it as an HttpOnly cookie.
//
// This cookie is a Web Demo login session. It is NOT a
// Keyless credential and is never stored in Keyless.
// ==================================================

app.post(
  '/api/keyless/status',
  async (
    req,
    res
  ) => {
    try {
      const browserOrigin =
        req.get(
          'origin'
        );

      if (
        !isValidBrowserOrigin(
          browserOrigin
        )
      ) {
        return res
          .status(403)
          .json({
            error:
              'Browser origin is not allowed to check this Keyless sign-in',
          });
      }

      const {
        transactionId,
      } =
        req.body ?? {};

      if (
        typeof transactionId !==
          'string' ||
        !transactionId
      ) {
        return res
          .status(400)
          .json({
            error:
              'transactionId is required',
          });
      }

      const transaction =
        pendingWebTransactions.get(
          transactionId
        );

      if (!transaction) {
        return res
          .status(404)
          .json({
            error:
              'Web sign-in transaction was not found',
          });
      }

      if (readCookie(req.headers.cookie, BROWSER_BINDING_COOKIE) !== transaction.browserBinding.cookie) {
        return res.status(401).json({ error: 'Original sign-in browser is required.' });
      }

      // ------------------------------------------------
      // COMPLETED TRANSACTIONS CANNOT MINT A SESSION AGAIN
      // ------------------------------------------------
      //
      // After the first successful redemption, the
      // transaction becomes consumed.
      //
      // A browser that ALREADY possesses the session
      // cookie may still make an idempotent status check.
      // But possession of the old transaction ID alone
      // can no longer issue/reissue a login cookie.
      // ------------------------------------------------

      if (
        transaction.status ===
        'consumed'
      ) {
        const presentedSessionId =
          readCookie(
            req.headers.cookie,
            WEB_SESSION_COOKIE
          );

        const existingSession =
          transaction.webSessionId
            ? webDemoSessions.get(
                transaction.webSessionId
              )
            : undefined;

        if (
          !presentedSessionId ||
          !transaction.webSessionId ||
          presentedSessionId !==
            transaction.webSessionId ||
          !existingSession ||
          !isWebSessionTrusted(existingSession) ||
          existingSession.expiresAt <=
            Date.now()
        ) {
          return res
            .status(409)
            .json({
              error:
                'Web sign-in transaction has already been consumed',
            });
        }

        /*
         * Important:
         * Do NOT send Set-Cookie again here.
         *
         * The caller already proved possession of the
         * Web Demo session cookie created by the first
         * successful redemption.
         */
        return res.json({
          status:
            'approved',

          appName:
            existingSession.appName,

          origin:
            existingSession.origin,

          computerName:
            existingSession.computerName,

          authenticatedAt:
            existingSession.authenticatedAt,
        });
      }

      if (!verifyBrowserRedemption(transaction, req.body?.browserSignature)) {
        return res.status(401).json({ error: 'Valid browser session proof is required.' });
      }
      // Consume before awaiting the backend; duplicate signed polls cannot race.
      transaction.browserNonce = createOpaqueToken();
      const statusResponse =
        await fetch(
          `${KEYLESS_SERVER}/auth/${encodeURIComponent(
            transaction.authId
          )}`,
          {
            method:
              'GET',

            headers: {
              'Cache-Control':
                'no-store',
            },
          }
        );

      const statusBody =
        await readResponseBody(
          statusResponse
        );

      if (!statusResponse.ok) {
        return res
          .status(
            statusResponse.status
          )
          .type(
            'application/json'
          )
          .send(
            statusBody
          );
      }

      const authSession =
        JSON.parse(
          statusBody
        ) as AuthSessionResponse;

      // ------------------------------------------------
      // VERIFY KEYLESS RETURNED THE SAME TRANSACTION
      // CONTEXT WEB DEMO STORED SERVER-SIDE.
      // ------------------------------------------------

      if (
        authSession.challenge !== transaction.challenge ||
        authSession.expiresAt !== transaction.expiresAt ||
        authSession.authId !==
          transaction.authId ||
        authSession.credentialId !==
          transaction.credentialId ||
        authSession.computerDeviceId !==
          transaction.computerDeviceId ||
        authSession.computerPublicKey !==
          transaction.computerPublicKey ||
        authSession.appId !==
          transaction.appId ||
        authSession.appName !==
          transaction.appName ||
        authSession.origin !==
          transaction.origin
      ) {
        throw new Error(
          'Keyless returned authentication status for unexpected context.'
        );
      }

      if (
        authSession.status ===
        'pending'
      ) {
        return res.json({
          status:
            'pending',
          browserNonce: transaction.browserNonce,

          expiresAt:
            authSession.expiresAt,
        });
      }

      if (
        authSession.status ===
          'denied' ||
        authSession.status ===
          'expired'
      ) {
        /*
         * A denied or expired browser transaction has no
         * legitimate future use.
         */
        pendingWebTransactions.delete(
          transactionId
        );

        return res.json({
          status:
            authSession.status,
        });
      }

      if (
        authSession.status !==
        'approved'
      ) {
        throw new Error(
          'Keyless returned an unknown authentication status.'
        );
      }

      // A mutable database status is never sufficient to authorize a session.
      if (!verifyPinnedPhoneApproval(transaction, authSession.approvalSignature)) {
        return res.status(401).json({ error: 'Valid phone approval proof is required.' });
      }

      // ------------------------------------------------
      // RACE / DOUBLE-REDEMPTION CHECK
      // ------------------------------------------------
      //
      // Another status request may have been waiting on
      // the Keyless fetch at the same time as this one.
      // Re-read the live map entry before minting the
      // relying-party session.
      // ------------------------------------------------

      const liveTransaction =
        pendingWebTransactions.get(
          transactionId
        );

      if (
        !liveTransaction ||
        liveTransaction !==
          transaction ||
        liveTransaction.status !==
          'pending'
      ) {
        return res
          .status(409)
          .json({
            error:
              'Web sign-in transaction has already been consumed',
          });
      }

      // ------------------------------------------------
      // KEYLESS APPROVAL IS VALID.
      // REDEEM TRANSACTION EXACTLY ONCE.
      // ------------------------------------------------

      const webSessionId =
        createOpaqueToken();

      const authenticatedAt =
        authSession.approvedAt ??
        Date.now();

      const webSession: WebDemoSession = {
        credentialId: transaction.credentialId,
        phonePublicKey: transaction.verifiedPhonePublicKey!,
        sessionId:
          webSessionId,

        appId:
          transaction.appId,

        appName:
          transaction.appName,

        origin:
          transaction.origin,

        computerDeviceId:
          transaction.computerDeviceId,

        computerName:
          transaction.computerName,

        authenticatedAt,

        expiresAt:
          Date.now() +
          WEB_SESSION_TTL_MS,
      };

      /*
       * These operations are synchronous in this
       * prototype. Mark the transaction consumed before
       * returning the session cookie so the old
       * transaction ID cannot mint another login.
       */
      webDemoSessions.set(
        webSessionId,
        webSession
      );

      transaction.status =
        'consumed';

      transaction.webSessionId =
        webSessionId;

      pendingWebTransactions.set(
        transactionId,
        transaction
      );

      console.log('');
      console.log(
        '✓ Web Demo relying-party session established'
      );

      console.log(
        '✓ Web sign-in transaction consumed'
      );

      console.log(
        `App: ${webSession.appName}`
      );

      console.log(
        `Origin: ${webSession.origin}`
      );

      console.log(
        `Computer: ${webSession.computerName}`
      );

      console.log('');

      res.setHeader(
        'Set-Cookie',
        buildWebSessionCookie(
          webSessionId
        )
      );

      return res.json({
        status:
          'approved',

        appName:
          webSession.appName,

        origin:
          webSession.origin,

        computerName:
          webSession.computerName,

        authenticatedAt:
          webSession.authenticatedAt,
      });
    } catch (error) {
      console.error('');
      console.error(
        'Could not check Keyless web authentication status'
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

      return res
        .status(500)
        .json({
          error:
            'Unable to check Keyless sign-in status',
        });
    }
  }
);

// ==================================================
// WEB DEMO SESSION STATUS
// ==================================================

// Phone status is available only to a current, independently trusted session.
app.get('/api/phones', (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  if (req.get('origin') && !isValidBrowserOrigin(req.get('origin'))) return res.status(403).json({error:'Original website required.'});
  const id = readCookie(req.headers.cookie, WEB_SESSION_COOKIE);
  const session = id ? webDemoSessions.get(id) : undefined;
  if (!session || session.expiresAt <= Date.now() || !isWebSessionTrusted(session)) return res.status(401).json({error:'Sign in to view your phones.'});
  try {
    const testDirectory = process.env?.KEYLESS_TEST_PHONE_TRUST_DIRECTORY;
    const document = JSON.parse(fs.readFileSync(path.join(testDirectory || path.join(process.cwd(), '.keyless'), 'trusted-phone-keys.json'), 'utf8'));
    if (document.recovery !== undefined && !Array.isArray(document.recovery)) throw new Error('Invalid recovery settings');
    const phones = document.credentials.map((phone: {credentialId:string;publicKey:string}) => ({
      credentialId: phone.credentialId,
      current: phone.credentialId === session.credentialId,
      status: (document.revoked || []).some((p: {credentialId:string;publicKey:string}) => p.credentialId === phone.credentialId || p.publicKey === phone.publicKey) ? 'revoked' : 'trusted',
      recoveryEnabled: (document.recovery || []).some((r: {credentialId:string;publicKey:string;appId:string;origin:string}) => r.credentialId === phone.credentialId && r.publicKey === phone.publicKey && r.appId === WEB_APP_ID && r.origin === WEB_APP_ORIGIN),
    }));
    return res.json({phones, scope:'This website on this computer', testMode:process.env?.KEYLESS_ISOLATED_SIGNIN_TEST === '1'});
  } catch { return res.status(503).json({error:'Phone settings are unavailable. Nothing was changed.'}); }
});
for (const [route, file, type] of [
  ['/phones', 'phone-management.html', 'text/html; charset=utf-8'],
  ['/phone-management.js', 'phone-management.js', 'application/javascript'],
  ['/phone-management.css', 'phone-management.css', 'text/css'],
]) app.get(route, (_req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Content-Security-Policy', "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'");
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.type(type).send(fs.readFileSync(path.join(process.cwd(), 'src', file), 'utf8'));
});

app.post('/api/logout', (req, res) => {
  if (!isValidBrowserOrigin(req.get('origin'))) return res.status(403).json({ error: 'Original website required.' });
  const sessionId = readCookie(req.headers.cookie, WEB_SESSION_COOKIE);
  if (sessionId) webDemoSessions.delete(sessionId);
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Set-Cookie', buildExpiredWebSessionCookie());
  return res.json({ authenticated: false });
});

app.get(
  '/api/session',
  (
    req,
    res
  ) => {
    res.setHeader('Cache-Control', 'no-store');
    const sessionId =
      readCookie(
        req.headers.cookie,
        WEB_SESSION_COOKIE
      );

    if (!sessionId) {
      return res.json({
        authenticated:
          false,
      });
    }

    const session =
      webDemoSessions.get(
        sessionId
      );

    if (
      !session ||
      !isWebSessionTrusted(session) ||
      session.expiresAt <=
        Date.now()
    ) {
      if (session) {
        webDemoSessions.delete(
          sessionId
        );
      }

      res.setHeader(
        'Set-Cookie',
        buildExpiredWebSessionCookie()
      );

      return res.json({
        authenticated:
          false,
      });
    }

    return res.json({
      authenticated:
        true,

      appName:
        session.appName,

      origin:
        session.origin,

      computerName:
        session.computerName,

      authenticatedAt:
        session.authenticatedAt,

      expiresAt:
        session.expiresAt,
    });
  }
);

// ==================================================
// DEMO WEBSITE
// ==================================================

app.get(
  '/',
  (_req, res) => {
    res.type(
      'html'
    );

    res.send(`
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />

  <meta
    name="viewport"
    content="width=device-width, initial-scale=1.0"
  />

  <title>Keyless Web Demo</title>

  <style>
    * {
      box-sizing: border-box;
    }

    body {
      margin: 0;

      min-height: 100vh;

      display: flex;
      align-items: center;
      justify-content: center;

      font-family:
        Inter,
        system-ui,
        -apple-system,
        BlinkMacSystemFont,
        "Segoe UI",
        sans-serif;

      background:
        #f5f5f7;

      color:
        #151515;
    }

    .card {
      width: 100%;
      max-width: 420px;

      padding: 40px;

      background:
        white;

      border-radius:
        24px;

      box-shadow:
        0 18px 60px
        rgba(0, 0, 0, 0.08);

      text-align:
        center;
    }

    .logo {
      width: 64px;
      height: 64px;

      margin:
        0 auto 22px;

      display: flex;
      align-items: center;
      justify-content: center;

      border-radius:
        18px;

      background:
        #111111;

      color:
        white;

      font-size:
        28px;

      font-weight:
        700;
    }

    h1 {
      margin:
        0 0 10px;

      font-size:
        30px;
    }

    .subtitle {
      margin:
        0 0 32px;

      line-height:
        1.6;

      color:
        #666666;
    }

    button {
      width:
        100%;

      border:
        0;

      border-radius:
        14px;

      padding:
        15px 18px;

      font-size:
        16px;

      font-weight:
        600;

      cursor:
        pointer;

      background:
        #111111;

      color:
        white;
    }

    button:hover:not(:disabled) {
      opacity:
        0.88;
    }

    button:disabled {
      opacity:
        0.55;

      cursor:
        default;
    }

    .origin {
      margin-top:
        24px;

      padding:
        12px;

      border-radius:
        12px;

      background:
        #f3f3f5;

      color:
        #666666;

      font-family:
        monospace;

      font-size:
        13px;
    }

    .status {
      margin-top:
        20px;

      min-height:
        48px;

      color:
        #555555;

      font-size:
        14px;

      line-height:
        1.6;

      white-space:
        pre-line;
    }

    .status.success {
      color:
        #18794e;
    }

    .status.error {
      color:
        #b42318;
    }
  </style>
</head>

<body>
  <main class="card">

    <div class="logo">
      K
    </div>

    <h1 id="title">
      Web Demo
    </h1>
    ${process.env?.KEYLESS_ISOLATED_SIGNIN_TEST === '1' ? '<p>Enrollment verification test — using temporary phone trust.</p>' : ''}

    <p
      id="subtitle"
      class="subtitle"
    >
      Sign in without entering a password.
      Your phone will confirm your identity
      through Keyless.
    </p>

    <button id="keylessButton">
      Sign in with Keyless
    </button>
    <button id="finishButton" hidden>Finished — sign out</button>
    <p><a href="/phones">Your phones and recovery</a></p>

    <div
      id="status"
      class="status"
    >
      Ready to sign in.
    </div>

    <div class="origin">
      Origin:
      ${WEB_APP_ORIGIN}
    </div>

  </main>

  <script>
    const finishButton = document.getElementById('finishButton');
    let signedIn = false;
    let checkingSession = false;
    let sessionEpoch = 0;
    function showSession(session) {
      signedIn = true;
      title.textContent = 'Signed in';
      subtitle.textContent = 'You are signed in to ' + session.appName + '. Sign out when you have finished.';
      button.hidden = true;
      finishButton.hidden = false;
      setStatus('Your phone approved this sign-in.', 'success');
    }
    function showSignedOut(message) {
      sessionEpoch++;
      signedIn = false;
      title.textContent = 'Web Demo';
      subtitle.textContent = 'Sign in with Keyless and approve on your phone.';
      button.hidden = false;
      button.disabled = false;
      finishButton.hidden = true;
      setStatus(message);
    }
    async function refreshSession(initial = false) {
      if (checkingSession || finishButton.disabled || (!initial && !signedIn)) return;
      checkingSession = true;
      const epoch = sessionEpoch;
      try {
        const response = await fetch('/api/session', { credentials: 'same-origin', cache: 'no-store' });
        if (!response.ok) throw new Error('Could not check your session.');
        const session = await response.json();
        if (epoch !== sessionEpoch) return;
        if (session.authenticated) showSession(session);
        else if (signedIn) showSignedOut('Your session ended. Sign in again to continue.');
      } catch {
        if (signedIn) setStatus('Connection lost. Your sign-in status could not be checked. Try signing out again when connected.', 'error');
      } finally { checkingSession = false; }
    }
    finishButton.addEventListener('click', async () => {
      sessionEpoch++;
      finishButton.disabled = true;
      try {
        const response = await fetch('/api/logout', { method: 'POST', credentials: 'same-origin' });
        if (!response.ok) throw new Error('Sign-out did not finish. Try again.');
        showSignedOut('You have signed out.');
      } catch (error) { setStatus(error.message || 'Sign-out did not finish. Try again.', 'error'); }
      finally { finishButton.disabled = false; }
    });
    const KEYLESS_AGENT =
      'http://127.0.0.1:4100';

    const BROWSER_DB_NAME =
      'keyless-browser-agent-v1';

    const BROWSER_DB_STORE =
      'client';

    const BROWSER_DB_RECORD =
      'active';

    const button =
      document.getElementById(
        'keylessButton'
      );

    const status =
      document.getElementById(
        'status'
      );

    const title =
      document.getElementById(
        'title'
      );

    const subtitle =
      document.getElementById(
        'subtitle'
      );

    function setStatus(
      message,
      type = ''
    ) {
      status.textContent =
        message;

      status.className =
        'status' +
        (
          type
            ? ' ' + type
            : ''
        );
    }

    async function readJson(
      response
    ) {
      const text =
        await response.text();

      if (!text) {
        return {};
      }

      try {
        return JSON.parse(
          text
        );
      } catch {
        throw new Error(
          text
        );
      }
    }

    function wait(
      milliseconds
    ) {
      return new Promise(
        (resolve) => {
          setTimeout(
            resolve,
            milliseconds
          );
        }
      );
    }

    function bytesToBase64(
      bytes
    ) {
      const view =
        bytes instanceof Uint8Array
          ? bytes
          : new Uint8Array(
              bytes
            );

      let binary =
        '';

      for (
        let index = 0;
        index < view.length;
        index += 1
      ) {
        binary +=
          String.fromCharCode(
            view[index]
          );
      }

      return btoa(
        binary
      );
    }

    function bytesToBase64Url(
      bytes
    ) {
      return bytesToBase64(
        bytes
      )
        .replace(
          /\\+/g,
          '-'
        )
        .replace(
          /\\//g,
          '_'
        )
        .replace(
          /=+$/g,
          ''
        );
    }

    function randomBase64Url(
      length
    ) {
      const bytes =
        new Uint8Array(
          length
        );

      crypto.getRandomValues(
        bytes
      );

      return bytesToBase64Url(
        bytes
      );
    }

    function createClientId() {
      if (
        typeof crypto.randomUUID ===
        'function'
      ) {
        return crypto.randomUUID();
      }

      return (
        'browser-' +
        randomBase64Url(
          24
        )
      );
    }

    async function sha256Base64Url(
      value
    ) {
      const digest =
        await crypto.subtle.digest(
          'SHA-256',
          new TextEncoder().encode(
            value
          )
        );

      return bytesToBase64Url(
        digest
      );
    }

    async function signBrowserMessage(
      privateKey,
      message
    ) {
      const signature =
        await crypto.subtle.sign(
          {
            name:
              'ECDSA',

            hash:
              'SHA-256',
          },

          privateKey,

          new TextEncoder().encode(
            message
          )
        );

      return bytesToBase64(
        signature
      );
    }

    // ================================================
    // BROWSER PRIVATE-KEY STORAGE
    // ================================================
    //
    // IndexedDB can store CryptoKey objects directly.
    // We persist only the NON-EXPORTABLE private key.
    // ================================================

    function openBrowserDb() {
      return new Promise(
        (
          resolve,
          reject
        ) => {
          const request =
            indexedDB.open(
              BROWSER_DB_NAME,
              1
            );

          request.onupgradeneeded =
            () => {
              const db =
                request.result;

              if (
                !db.objectStoreNames.contains(
                  BROWSER_DB_STORE
                )
              ) {
                db.createObjectStore(
                  BROWSER_DB_STORE
                );
              }
            };

          request.onsuccess =
            () => {
              resolve(
                request.result
              );
            };

          request.onerror =
            () => {
              reject(
                request.error ||
                  new Error(
                    'Could not open browser key storage.'
                  )
              );
            };
        }
      );
    }

    async function getStoredBrowserClient() {
      const db =
        await openBrowserDb();

      try {
        return await new Promise(
          (
            resolve,
            reject
          ) => {
            const transaction =
              db.transaction(
                BROWSER_DB_STORE,
                'readonly'
              );

            const store =
              transaction.objectStore(
                BROWSER_DB_STORE
              );

            const request =
              store.get(
                BROWSER_DB_RECORD
              );

            request.onsuccess =
              () => {
                resolve(
                  request.result ||
                    null
                );
              };

            request.onerror =
              () => {
                reject(
                  request.error ||
                    new Error(
                      'Could not read browser key storage.'
                    )
                );
              };
          }
        );
      } finally {
        db.close();
      }
    }

    async function saveBrowserClient(
      client
    ) {
      const db =
        await openBrowserDb();

      try {
        await new Promise(
          (
            resolve,
            reject
          ) => {
            const transaction =
              db.transaction(
                BROWSER_DB_STORE,
                'readwrite'
              );

            const store =
              transaction.objectStore(
                BROWSER_DB_STORE
              );

            store.put(
              client,
              BROWSER_DB_RECORD
            );

            transaction.oncomplete =
              () => {
                resolve();
              };

            transaction.onerror =
              () => {
                reject(
                  transaction.error ||
                    new Error(
                      'Could not save browser key storage.'
                    )
                );
              };

            transaction.onabort =
              () => {
                reject(
                  transaction.error ||
                    new Error(
                      'Browser key storage was aborted.'
                    )
                );
              };
          }
        );
      } finally {
        db.close();
      }
    }

    // ================================================
    // CREATE NON-EXPORTABLE BROWSER PRIVATE KEY
    // ================================================
    //
    // Generate the private key as non-exportable from the start.
    // WebCrypto still allows exporting the public key for registration.
    // Persist only the non-exportable private CryptoKey in IndexedDB.
    // ================================================

    async function createBrowserKeyMaterial() {
      const generated =
        await crypto.subtle.generateKey(
          {
            name:
              'ECDSA',

            namedCurve:
              'P-256',
          },

          false,

          [
            'sign',
            'verify',
          ]
        );

      const exportedPublic =
        await crypto.subtle.exportKey(
          'jwk',
          generated.publicKey
        );

      const publicKeyJwk = {
        kty:
          'EC',

        crv:
          'P-256',

        x:
          exportedPublic.x,

        y:
          exportedPublic.y,
      };

      if (
        !publicKeyJwk.x ||
        !publicKeyJwk.y
      ) {
        throw new Error(
          'Browser could not create a valid public authentication key.'
        );
      }

      return {
        privateKey:
          generated.privateKey,

        publicKeyJwk,
      };
    }

    // ================================================
    // BROWSER REGISTRATION CANONICAL MESSAGE
    // ================================================

    function createBrowserRegistrationMessage(
      input
    ) {
      return JSON.stringify({
        type:
          'keyless-browser-agent-register-v1',

        clientId:
          input.clientId,

        origin:
          '${WEB_APP_ORIGIN}',

        publicKeyJwk: {
          kty:
            input.publicKeyJwk.kty,

          crv:
            input.publicKeyJwk.crv,

          x:
            input.publicKeyJwk.x,

          y:
            input.publicKeyJwk.y,
        },

        bootstrapCode:
          input.bootstrapCode,

        registrationNonce:
          input.registrationNonce,
      });
    }

    async function registerBrowserClient(
      bootstrapCode
    ) {
      setStatus(
        'Creating a browser authentication key...'
      );

      const keyMaterial =
        await createBrowserKeyMaterial();

      const clientId =
        createClientId();

      const registrationNonce =
        randomBase64Url(
          24
        );

      const message =
        createBrowserRegistrationMessage({
          clientId,

          publicKeyJwk:
            keyMaterial.publicKeyJwk,

          bootstrapCode,

          registrationNonce,
        });

      const signature =
        await signBrowserMessage(
          keyMaterial.privateKey,
          message
        );

      const response =
        await fetch(
          KEYLESS_AGENT +
            '/browser/register',
          {
            method:
              'POST',

            headers: {
              'Content-Type':
                'application/json',
            },

            body:
              JSON.stringify({
                clientId,

                publicKeyJwk:
                  keyMaterial.publicKeyJwk,

                bootstrapCode,

                registrationNonce,

                signature,
              }),
          }
        ).catch(() => {
          throw new Error('Cannot reach Keyless Desktop. Make sure it is running on this computer, then try again. If it is already running, check this browser’s permission to access your local network.');
        });

      const body =
        await readJson(
          response
        );

      if (
        !response.ok
      ) {
        throw new Error(
          body.error ||
            'Keyless Desktop Agent rejected browser registration.'
        );
      }

      if (
        body.clientId !==
          clientId ||
        body.origin !==
          '${WEB_APP_ORIGIN}'
      ) {
        throw new Error(
          'Keyless Desktop Agent returned unexpected browser registration context.'
        );
      }

      const client = {
        version:
          1,

        clientId,

        origin:
          '${WEB_APP_ORIGIN}',

        publicKeyJwk:
          keyMaterial.publicKeyJwk,

        privateKey:
          keyMaterial.privateKey,

        registeredAt:
          body.registeredAt ||
          Date.now(),
      };

      await saveBrowserClient(
        client
      );

      return client;
    }

    // ================================================
    // ENSURE THIS BROWSER IS THE REGISTERED CLIENT
    // ================================================

    async function ensureBrowserClient() {
      if (
        !window.isSecureContext ||
        !window.crypto ||
        !window.crypto.subtle ||
        !window.indexedDB
      ) {
        throw new Error(
          'This browser does not provide the secure WebCrypto/IndexedDB features Keyless needs.'
        );
      }

      const response =
        await fetch(
          KEYLESS_AGENT +
            '/browser/status',
          {
            method:
              'GET',

            cache:
              'no-store',
          }
        ).catch(() => {
          throw new Error('Cannot reach Keyless Desktop. Make sure it is running on this computer, then try again. If it is already running, check this browser’s permission to access your local network.');
        });

      const agentStatus =
        await readJson(
          response
        );

      if (
        !response.ok
      ) {
        throw new Error(
          agentStatus.error ||
            'Could not read Keyless browser-client status.'
        );
      }

      const stored =
        await getStoredBrowserClient();

      if (
        agentStatus.registered
      ) {
        if (
          !stored ||
          stored.version !==
            1 ||
          !stored.clientId ||
          !stored.privateKey
        ) {
          throw new Error(
            'This desktop agent is bound to a browser key that is not available in this browser. Remove the desktop agent browser registration before pairing a new browser.'
          );
        }

        if (
          stored.clientId !==
            agentStatus.clientId ||
          stored.origin !==
            agentStatus.origin
        ) {
          throw new Error(
            'The browser key does not match the browser client registered with this desktop agent.'
          );
        }

        return stored;
      }

      if (
        Date.now() >=
        agentStatus.bootstrapExpiresAt
      ) {
        throw new Error(
          'Browser setup code expired. Restart the desktop agent to create a new code, then try Sign in with Keyless again.'
        );
      }

      const bootstrapCode =
        window.prompt(
          'First-time Keyless browser setup.\\n\\nEnter the 8-digit ONE-TIME BROWSER SETUP CODE shown in the desktop-agent terminal:'
        );

      if (
        bootstrapCode ===
          null
      ) {
        throw new Error(
          'Browser setup was cancelled.'
        );
      }

      const cleanCode =
        bootstrapCode.trim();

      if (
        !/^\\d{8}$/.test(
          cleanCode
        )
      ) {
        throw new Error(
          'The browser setup code must contain exactly 8 digits.'
        );
      }

      return registerBrowserClient(
        cleanCode
      );
    }

    // ================================================
    // BROWSER-AUTHENTICATED DESKTOP SIGNING REQUEST
    // ================================================

    function createCanonicalDesktopProofBody(
      proof
    ) {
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

    function createBrowserAgentRequestMessage(
      browserChallenge,
      bodySha256
    ) {
      return JSON.stringify({
        type:
          'keyless-browser-agent-request-v1',

        challengeId:
          browserChallenge.challengeId,

        nonce:
          browserChallenge.nonce,

        clientId:
          browserChallenge.clientId,

        origin:
          browserChallenge.origin,

        method:
          'POST',

        path:
          '/sign-desktop-proof',

        bodySha256,
      });
    }

    async function getBrowserChallenge(
      client
    ) {
      const response =
        await fetch(
          KEYLESS_AGENT +
            '/browser/challenge',
          {
            method:
              'POST',

            headers: {
              'Content-Type':
                'application/json',
            },

            body:
              JSON.stringify({
                clientId:
                  client.clientId,
              }),
          }
        ).catch(() => {
          throw new Error('Cannot reach Keyless Desktop. Make sure it is running on this computer, then try again. If it is already running, check this browser’s permission to access your local network.');
        });

      const challenge =
        await readJson(
          response
        );

      if (
        !response.ok
      ) {
        throw new Error(
          challenge.error ||
            'Keyless Desktop Agent could not create a browser challenge.'
        );
      }

      if (
        challenge.clientId !==
          client.clientId ||
        challenge.origin !==
          '${WEB_APP_ORIGIN}' ||
        !challenge.challengeId ||
        !challenge.nonce
      ) {
        throw new Error(
          'Keyless Desktop Agent returned unexpected browser challenge context.'
        );
      }

      return challenge;
    }

    async function signDesktopProofThroughAgent(
      client,
      desktopProof
    ) {
      const browserChallenge =
        await getBrowserChallenge(
          client
        );

      const canonicalBody =
        createCanonicalDesktopProofBody(
          desktopProof
        );

      const bodySha256 =
        await sha256Base64Url(
          canonicalBody
        );

      const browserMessage =
        createBrowserAgentRequestMessage(
          browserChallenge,
          bodySha256
        );

      const browserSignature =
        await signBrowserMessage(
          client.privateKey,
          browserMessage
        );

      const response =
        await fetch(
          KEYLESS_AGENT +
            '/sign-desktop-proof',
          {
            method:
              'POST',

            headers: {
              'Content-Type':
                'application/json',

              'X-Keyless-Client-Id':
                client.clientId,

              'X-Keyless-Challenge-Id':
                browserChallenge.challengeId,

              'X-Keyless-Browser-Signature':
                browserSignature,
            },

            body:
              canonicalBody,
          }
        ).catch(() => {
          throw new Error('Cannot reach Keyless Desktop. Make sure it is running on this computer, then try again. If it is already running, check this browser’s permission to access your local network.');
        });

      const signed =
        await readJson(
          response
        );

      if (
        !response.ok
      ) {
        throw new Error(
          signed.error ||
            'Keyless Desktop Agent could not sign the desktop proof.'
        );
      }

      return signed;
    }

    async function startKeyless() {
      sessionEpoch++;
      button.disabled =
        true;

      let completed =
        false;

      try {
        // ----------------------------------------------
        // 1. FIND LOCAL KEYLESS DESKTOP AGENT
        // ----------------------------------------------

        setStatus(
          'Finding Keyless on this computer...'
        );

        const identityResponse =
          await fetch(
            KEYLESS_AGENT +
              '/identity',
            {
              method:
                'GET',

              cache:
                'no-store',
            }
          ).catch(() => {
          throw new Error('Cannot reach Keyless Desktop. Make sure it is running on this computer, then try again. If it is already running, check this browser’s permission to access your local network.');
        });

        const identity =
          await readJson(
            identityResponse
          );

        if (
          !identityResponse.ok
        ) {
          throw new Error(
            identity.error ||
              'Keyless Desktop Agent rejected the browser.'
          );
        }

        if (
          !identity.computerDeviceId ||
          !identity.computerPublicKey
        ) {
          throw new Error(
            'Keyless Desktop Agent returned an incomplete computer identity.'
          );
        }

        // ----------------------------------------------
        // 2. AUTHENTICATE THIS BROWSER TO THE AGENT
        // ----------------------------------------------

        setStatus(
          '✓ Keyless found\\nAuthenticating this browser...'
        );

        const browserClient =
          await ensureBrowserClient();

        setStatus(
          '✓ Browser authenticated\\nVerifying Web Demo...'
        );

        // ----------------------------------------------
        // 3. WEB BACKEND PROVES WEB DEMO IDENTITY
        // ----------------------------------------------

        const startResponse =
          await fetch(
            '/api/keyless/start',
            {
              method:
                'POST',

              headers: {
                'Content-Type':
                  'application/json',
              },

              body:
                JSON.stringify({
                  browserPublicKey: browserClient.publicKeyJwk,
                  computerDeviceId:
                    identity.computerDeviceId,

                  computerPublicKey:
                    identity.computerPublicKey,
                }),
            }
          );

        const desktopProof =
          await readJson(
            startResponse
          );

        if (
          !startResponse.ok
        ) {
          throw new Error(
            desktopProof.error ||
              'Web Demo could not start Keyless authentication.'
          );
        }

        // ----------------------------------------------
        // 4. VERIFY RETURNED PUBLIC PC CONTEXT
        // ----------------------------------------------

        if (
          desktopProof.computerDeviceId !==
          identity.computerDeviceId
        ) {
          throw new Error(
            'The Keyless challenge is for a different computer.'
          );
        }

        if (
          desktopProof.computerPublicKey !==
          identity.computerPublicKey
        ) {
          throw new Error(
            'The Keyless challenge contains a different computer public key.'
          );
        }

        if (
          desktopProof.appId !==
          '${WEB_APP_ID}' ||
          desktopProof.appName !==
          '${WEB_APP_NAME}' ||
          desktopProof.origin !==
          '${WEB_APP_ORIGIN}'
        ) {
          throw new Error(
            'The Keyless challenge contains unexpected website context.'
          );
        }

        setStatus(
          '✓ Web Demo verified\\nProving this computer...'
        );

        // ----------------------------------------------
        // 5. BROWSER PROVES ITS PRIVATE KEY TO AGENT,
        //    THEN AGENT SIGNS THE ONE-TIME PC PROOF
        // ----------------------------------------------

        const signed =
          await signDesktopProofThroughAgent(
            browserClient,
            {
              proofId:
                desktopProof.proofId,

              challenge:
                desktopProof.challenge,

              computerDeviceId:
                desktopProof.computerDeviceId,

              computerPublicKey:
                desktopProof.computerPublicKey,

              appId:
                desktopProof.appId,

              appName:
                desktopProof.appName,

              origin:
                desktopProof.origin,

              expiresAt:
                desktopProof.expiresAt,
            }
          );

        if (
          signed.proofId !==
          desktopProof.proofId ||
          !signed.signature
        ) {
          throw new Error(
            'Keyless Desktop Agent returned an invalid proof response.'
          );
        }

        // ----------------------------------------------
        // 6. SEND DESKTOP SIGNATURE TO KEYLESS
        // ----------------------------------------------

        setStatus(
          '✓ Browser authenticated\\n✓ Web Demo verified\\n✓ ' +
            identity.computerName +
            ' proved its private key\\nCreating phone request...'
        );

        const phoneRequestResponse =
          await fetch(
            '/api/keyless/desktop-proof',
            {
              method:
                'POST',

              headers: {
                'Content-Type':
                  'application/json',
              },

              body:
                JSON.stringify({
                  proofId:
                    signed.proofId,

                  signature:
                    signed.signature,
                }),
            }
          );

        const phoneRequest =
          await readJson(
            phoneRequestResponse
          );

        if (
          !phoneRequestResponse.ok
        ) {
          throw new Error(
            phoneRequest.error ||
              'Keyless could not create the phone approval request.'
          );
        }

        if (
          phoneRequest.appId !==
            '${WEB_APP_ID}' ||
          phoneRequest.appName !==
            '${WEB_APP_NAME}' ||
          phoneRequest.origin !==
            '${WEB_APP_ORIGIN}' ||
          phoneRequest.computerDeviceId !==
            identity.computerDeviceId
        ) {
          throw new Error(
            'The phone approval request contains unexpected authentication context.'
          );
        }

        // ----------------------------------------------
        // 7. WAIT FOR PHONE APPROVAL
        // ----------------------------------------------

        if (
          !phoneRequest.transactionId
        ) {
          throw new Error(
            'Web Demo did not return a sign-in transaction ID.'
          );
        }

        setStatus(
          '✓ Browser authenticated\\n✓ Web Demo verified\\n✓ ' +
            identity.computerName +
            ' verified\\n\\nCheck your phone to approve\\n' +
            phoneRequest.origin,
          'success'
        );

        let finalStatus =
          null;

        while (
          Date.now() <=
          phoneRequest.expiresAt +
            2000
        ) {
          await wait(
            1000
          );

          const browserSignature = await signBrowserMessage(browserClient.privateKey,
            JSON.stringify({ type: 'keyless-web-redemption-v1',
              transactionId: phoneRequest.transactionId, nonce: phoneRequest.browserNonce,
              origin: '${WEB_APP_ORIGIN}', method: 'POST', path: '/api/keyless/status' }));
          const statusResponse =
            await fetch(
              '/api/keyless/status',
              {
                method:
                  'POST',

                headers: {
                  'Content-Type':
                    'application/json',
                },

                body:
                  JSON.stringify({
                    browserSignature,
                    transactionId:
                      phoneRequest.transactionId,
                  }),
              }
            );

          const authStatus =
            await readJson(
              statusResponse
            );

          if (!statusResponse.ok) {
            throw new Error(
              authStatus.error ||
                'Web Demo could not check the Keyless approval status.'
            );
          }

          if (
            authStatus.status ===
            'pending'
          ) {
            phoneRequest.browserNonce = authStatus.browserNonce;
            continue;
          }

          finalStatus =
            authStatus;

          break;
        }

        if (!finalStatus) {
          throw new Error(
            'The Keyless sign-in request expired before approval.'
          );
        }

        if (
          finalStatus.status ===
          'denied'
        ) {
          throw new Error(
            'The sign-in request was denied on your phone.'
          );
        }

        if (
          finalStatus.status ===
          'expired'
        ) {
          throw new Error(
            'The Keyless sign-in request expired.'
          );
        }

        if (
          finalStatus.status !==
          'approved'
        ) {
          throw new Error(
            'Web Demo received an unexpected Keyless authentication status.'
          );
        }

        // ----------------------------------------------
        // 8. VERIFY WEB DEMO SESSION COOKIE EXISTS
        // ----------------------------------------------

        const sessionResponse =
          await fetch(
            '/api/session',
            {
              method:
                'GET',

              cache:
                'no-store',
            }
          );

        const session =
          await readJson(
            sessionResponse
          );

        if (
          !sessionResponse.ok ||
          !session.authenticated
        ) {
          throw new Error(
            'Keyless approval succeeded, but Web Demo could not establish its login session.'
          );
        }

        if (
          session.appName !==
            '${WEB_APP_NAME}' ||
          session.origin !==
            '${WEB_APP_ORIGIN}' ||
          session.computerName !==
            identity.computerName
        ) {
          throw new Error(
            'Web Demo session context does not match the approved Keyless sign-in.'
          );
        }

        // ----------------------------------------------
        // 9. PASSWORDLESS WEB SIGN-IN COMPLETE
        // ----------------------------------------------

        completed =
          true;

        showSession(session);

        console.log(
          'Keyless web sign-in complete:',
          {
            appName:
              session.appName,

            origin:
              session.origin,

            computerName:
              session.computerName,

            authenticatedAt:
              session.authenticatedAt,
          }
        );
      } catch (error) {
        console.error(
          'Keyless browser flow failed:',
          error
        );

        setStatus(
          error instanceof Error
            ? error.message
            : 'Keyless sign-in failed.',
          'error'
        );
      } finally {
        if (!completed) {
          button.disabled =
            false;
        }
      }
    }

    button.addEventListener(
      'click',
      () => {
        void startKeyless();
      }
    );
    void refreshSession(true);
    setInterval(() => { void refreshSession(); }, 15000);
    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState === 'visible') void refreshSession();
    });
  </script>
</body>
</html>
    `);
  }
);

// ==================================================
// START SERVER
// ==================================================

app.listen(
  PORT,
  () => {
    console.log('');
    console.log(
      'Keyless Web Demo running'
    );

    console.log(
      WEB_APP_ORIGIN
    );

    console.log('');

    console.log(
      `Registered application: ${WEB_APP_NAME}`
    );

    console.log(
      `Registered origin: ${WEB_APP_ORIGIN}`
    );

    console.log('');
  }
);
