import fs from 'node:fs';
import path from 'node:path';

import {
  createServer,
  IncomingMessage,
  ServerResponse,
} from 'node:http';

import {
  sign,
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
    'Content-Type'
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
    // SIGN ONE-TIME DESKTOP PROOF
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

    console.log(
      'Desktop private key remains local.'
    );

    console.log('');
  }
);