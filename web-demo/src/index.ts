import express from 'express';

import {
  randomBytes,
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


type PendingWebTransaction = {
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

      const transactionId =
        createOpaqueToken();

      pendingWebTransactions.set(
        transactionId,
        {
          transactionId,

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

      console.log(
        `Web transaction: ${transactionId}`
      );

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

app.get(
  '/api/session',
  (
    req,
    res
  ) => {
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
    const KEYLESS_AGENT =
      'http://127.0.0.1:4100';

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

    async function startKeyless() {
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
          );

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

        setStatus(
          '✓ Keyless found\\nVerifying Web Demo...'
        );

        // ----------------------------------------------
        // 2. WEB BACKEND PROVES WEB DEMO IDENTITY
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
        // 3. VERIFY RETURNED PUBLIC PC CONTEXT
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
        // 4. LOCAL DESKTOP AGENT SIGNS ONE-TIME PROOF
        // ----------------------------------------------

        const signatureResponse =
          await fetch(
            KEYLESS_AGENT +
              '/sign-desktop-proof',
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
                }),
            }
          );

        const signed =
          await readJson(
            signatureResponse
          );

        if (
          !signatureResponse.ok
        ) {
          throw new Error(
            signed.error ||
              'Keyless Desktop Agent could not sign the desktop proof.'
          );
        }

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
        // 5. SEND DESKTOP SIGNATURE TO KEYLESS
        // ----------------------------------------------

        setStatus(
          '✓ Web Demo verified\\n✓ ' +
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
        // 6. WAIT FOR PHONE APPROVAL
        // ----------------------------------------------

        if (
          !phoneRequest.transactionId
        ) {
          throw new Error(
            'Web Demo did not return a sign-in transaction ID.'
          );
        }

        setStatus(
          '✓ Web Demo verified\\n✓ ' +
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
        // 7. VERIFY WEB DEMO SESSION COOKIE EXISTS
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
        // 8. PASSWORDLESS WEB SIGN-IN COMPLETE
        // ----------------------------------------------

        completed =
          true;

        title.textContent =
          'Signed in';

        subtitle.textContent =
          'Your Keyless approval was verified and Web Demo created a secure login session.';

        button.textContent =
          'Signed in with Keyless';

        button.disabled =
          true;

        setStatus(
          '✓ Phone approval verified\\n✓ Website origin verified\\n✓ Web session established',
          'success'
        );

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
