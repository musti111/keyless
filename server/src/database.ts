import fs from 'node:fs';
import path from 'node:path';

import Database from 'better-sqlite3';

// ==================================================
// DATABASE LOCATION
// ==================================================

const DATA_DIRECTORY =
  path.join(
    process.cwd(),
    'data'
  );

if (
  !fs.existsSync(
    DATA_DIRECTORY
  )
) {
  fs.mkdirSync(
    DATA_DIRECTORY,
    {
      recursive: true,
    }
  );
}

const DATABASE_PATH =
  path.join(
    DATA_DIRECTORY,
    'keyless.db'
  );

// ==================================================
// OPEN DATABASE
// ==================================================

export const db =
  new Database(
    DATABASE_PATH
  );

db.pragma(
  'journal_mode = WAL'
);

db.pragma(
  'foreign_keys = ON'
);

// ==================================================
// PHONE CREDENTIALS
// ==================================================

db.exec(`
  CREATE TABLE IF NOT EXISTS credentials (
    credential_id TEXT PRIMARY KEY,
    public_key TEXT NOT NULL,
    device_name TEXT NOT NULL,
    created_at INTEGER NOT NULL
  );
`);

// ==================================================
// REGISTERED APPLICATIONS
// ==================================================

/*
 * Applications using Keyless are registered
 * independently from individual users.
 *
 * app_public_key contains PUBLIC information only.
 *
 * The application's private signing key must never
 * be stored in this database.
 */

db.exec(`
  CREATE TABLE IF NOT EXISTS registered_apps (
    app_id TEXT PRIMARY KEY,

    app_name TEXT NOT NULL,

    app_type TEXT NOT NULL
      CHECK (
        app_type IN (
          'native',
          'web',
          'test'
        )
      ),

    app_public_key TEXT,

    created_at INTEGER NOT NULL,

    disabled_at INTEGER
  );
`);

db.exec(`
  CREATE INDEX IF NOT EXISTS
    idx_registered_apps_active
  ON registered_apps (
    disabled_at
  );
`);

db.exec(`
  CREATE INDEX IF NOT EXISTS
    idx_registered_apps_type
  ON registered_apps (
    app_type
  );
`);

// ==================================================
// REGISTERED APPLICATION ORIGINS
// ==================================================

db.exec(`
  CREATE TABLE IF NOT EXISTS registered_app_origins (
    app_id TEXT NOT NULL,

    origin TEXT NOT NULL,

    created_at INTEGER NOT NULL,

    PRIMARY KEY (
      app_id,
      origin
    ),

    FOREIGN KEY (
      app_id
    )
    REFERENCES registered_apps (
      app_id
    )
    ON DELETE CASCADE
  );
`);

db.exec(`
  CREATE INDEX IF NOT EXISTS
    idx_registered_app_origins_origin
  ON registered_app_origins (
    origin
  );
`);

// ==================================================
// BUILT-IN DEVELOPMENT APPLICATIONS
// ==================================================

const DEMO_APP_ID =
  'demoapp';

const DEMO_APP_NAME =
  'DemoApp';

const DEMO_APP_TYPE =
  'native';

/*
 * PUBLIC key only.
 *
 * The matching private key remains inside:
 *
 * desktop/.keyless/apps/demoapp/demoapp-private.pem
 *
 * That private key must never be copied here.
 */
const DEMO_APP_PUBLIC_KEY =
  `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAAY3ApOJANwzTLovkg/1Qxztfti+I9L5ufmem5GBnL68=
-----END PUBLIC KEY-----
`;

type RegisteredAppRow = {
  app_id: string;
  app_name: string;
  app_type: string;

  app_public_key:
    | string
    | null;

  created_at: number;

  disabled_at:
    | number
    | null;
};

const existingDemoApp =
  db.prepare(`
    SELECT
      app_id,
      app_name,
      app_type,
      app_public_key,
      created_at,
      disabled_at
    FROM registered_apps
    WHERE app_id = ?
  `).get(
    DEMO_APP_ID
  ) as
    | RegisteredAppRow
    | undefined;

if (!existingDemoApp) {
  db.prepare(`
    INSERT INTO registered_apps (
      app_id,
      app_name,
      app_type,
      app_public_key,
      created_at,
      disabled_at
    )
    VALUES (
      ?, ?, ?, ?, ?, NULL
    )
  `).run(
    DEMO_APP_ID,
    DEMO_APP_NAME,
    DEMO_APP_TYPE,
    DEMO_APP_PUBLIC_KEY,
    Date.now()
  );

  console.log(
    'Registered Keyless application: DemoApp'
  );

  console.log(
    '✓ DemoApp public key registered'
  );
} else {
  /*
   * Never silently replace an application's
   * cryptographic identity.
   *
   * If a public key already exists and differs
   * from the expected key, stop immediately.
   */
  if (
    existingDemoApp.app_public_key &&
    existingDemoApp.app_public_key.trim() !==
      DEMO_APP_PUBLIC_KEY.trim()
  ) {
    throw new Error(
      'DemoApp public key mismatch. Refusing to silently replace the registered application identity.'
    );
  }

  /*
   * If this is the first run after adding
   * application cryptographic identities,
   * app_public_key will still be NULL.
   *
   * In that case we initialise it once.
   */
  if (
    !existingDemoApp.app_public_key
  ) {
    db.prepare(`
      UPDATE registered_apps
      SET
        app_name = ?,
        app_type = ?,
        app_public_key = ?,
        disabled_at = NULL
      WHERE app_id = ?
    `).run(
      DEMO_APP_NAME,
      DEMO_APP_TYPE,
      DEMO_APP_PUBLIC_KEY,
      DEMO_APP_ID
    );

    console.log(
      '✓ DemoApp public key registered'
    );
  } else {
    db.prepare(`
      UPDATE registered_apps
      SET
        app_name = ?,
        app_type = ?,
        disabled_at = NULL
      WHERE app_id = ?
    `).run(
      DEMO_APP_NAME,
      DEMO_APP_TYPE,
      DEMO_APP_ID
    );
  }
}


// ==================================================
// BUILT-IN WEB DEVELOPMENT APPLICATION
// ==================================================

const WEB_DEMO_APP_ID =
  'web-demo';

const WEB_DEMO_APP_NAME =
  'Web Demo';

const WEB_DEMO_APP_TYPE =
  'web';

const WEB_DEMO_ORIGIN =
  'http://localhost:4000';

/*
 * PUBLIC key only.
 *
 * The matching private key remains inside:
 *
 * web-demo/.keyless/web-demo-private.pem
 *
 * It must never be copied into the Keyless database
 * or exposed to browser JavaScript.
 */
const WEB_DEMO_PUBLIC_KEY =
  `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAjSaEU0KIizSD2/hfFmpoC0Slpu6RFIUlYIKWj90SjkI=
-----END PUBLIC KEY-----
`;

const existingWebDemo =
  db.prepare(`
    SELECT
      app_id,
      app_name,
      app_type,
      app_public_key,
      created_at,
      disabled_at
    FROM registered_apps
    WHERE app_id = ?
  `).get(
    WEB_DEMO_APP_ID
  ) as
    | RegisteredAppRow
    | undefined;

if (!existingWebDemo) {
  db.prepare(`
    INSERT INTO registered_apps (
      app_id,
      app_name,
      app_type,
      app_public_key,
      created_at,
      disabled_at
    )
    VALUES (
      ?, ?, ?, ?, ?, NULL
    )
  `).run(
    WEB_DEMO_APP_ID,
    WEB_DEMO_APP_NAME,
    WEB_DEMO_APP_TYPE,
    WEB_DEMO_PUBLIC_KEY,
    Date.now()
  );

  console.log(
    'Registered Keyless web application: Web Demo'
  );

  console.log(
    '✓ Web Demo public key registered'
  );
} else {
  /*
   * Never silently replace the website backend's
   * cryptographic identity.
   */
  if (
    existingWebDemo.app_public_key &&
    existingWebDemo.app_public_key.trim() !==
      WEB_DEMO_PUBLIC_KEY.trim()
  ) {
    throw new Error(
      'Web Demo public key mismatch. Refusing to silently replace the registered application identity.'
    );
  }

  if (
    !existingWebDemo.app_public_key
  ) {
    db.prepare(`
      UPDATE registered_apps
      SET
        app_name = ?,
        app_type = ?,
        app_public_key = ?,
        disabled_at = NULL
      WHERE app_id = ?
    `).run(
      WEB_DEMO_APP_NAME,
      WEB_DEMO_APP_TYPE,
      WEB_DEMO_PUBLIC_KEY,
      WEB_DEMO_APP_ID
    );

    console.log(
      '✓ Web Demo public key registered'
    );
  } else {
    db.prepare(`
      UPDATE registered_apps
      SET
        app_name = ?,
        app_type = ?,
        disabled_at = NULL
      WHERE app_id = ?
    `).run(
      WEB_DEMO_APP_NAME,
      WEB_DEMO_APP_TYPE,
      WEB_DEMO_APP_ID
    );
  }
}

/*
 * The browser origin is public verification metadata.
 *
 * This row says that requests for the Web Demo may
 * claim exactly this development origin. Enforcement
 * is added in the next server step.
 */
db.prepare(`
  INSERT INTO registered_app_origins (
    app_id,
    origin,
    created_at
  )
  VALUES (?, ?, ?)
  ON CONFLICT (
    app_id,
    origin
  )
  DO NOTHING
`).run(
  WEB_DEMO_APP_ID,
  WEB_DEMO_ORIGIN,
  Date.now()
);

// ==================================================
// TRUSTED COMPUTERS
// ==================================================

db.exec(`
  CREATE TABLE IF NOT EXISTS trusted_computers (
    credential_id TEXT NOT NULL,
    computer_device_id TEXT NOT NULL,
    computer_name TEXT NOT NULL,
    computer_public_key TEXT NOT NULL,

    paired_at INTEGER NOT NULL,
    revoked_at INTEGER,

    PRIMARY KEY (
      credential_id,
      computer_device_id
    ),

    FOREIGN KEY (
      credential_id
    )
    REFERENCES credentials (
      credential_id
    )
    ON DELETE CASCADE
  );
`);

db.exec(`
  CREATE INDEX IF NOT EXISTS
    idx_trusted_computers_device
  ON trusted_computers (
    computer_device_id
  );
`);

db.exec(`
  CREATE INDEX IF NOT EXISTS
    idx_trusted_computers_active
  ON trusted_computers (
    credential_id,
    revoked_at
  );
`);

// ==================================================
// PAIRING SESSIONS
// ==================================================

db.exec(`
  CREATE TABLE IF NOT EXISTS pairing_sessions (
    pairing_id TEXT PRIMARY KEY,

    challenge TEXT NOT NULL,

    computer_device_id TEXT NOT NULL,
    computer_name TEXT NOT NULL,
    computer_public_key TEXT NOT NULL,

    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,

    status TEXT NOT NULL
      CHECK (
        status IN (
          'pending',
          'approved',
          'expired'
        )
      ),

    credential_id TEXT,

    FOREIGN KEY (
      credential_id
    )
    REFERENCES credentials (
      credential_id
    )
    ON DELETE SET NULL
  );
`);

db.exec(`
  CREATE INDEX IF NOT EXISTS
    idx_pairing_status
  ON pairing_sessions (
    status
  );
`);

db.exec(`
  CREATE INDEX IF NOT EXISTS
    idx_pairing_expires
  ON pairing_sessions (
    expires_at
  );
`);

// ==================================================
// APPLICATION AUTHENTICATION PROOFS
// ==================================================

/*
 * Before a registered application can ask Keyless
 * to create a desktop authentication proof, the
 * application must prove possession of its own
 * private Ed25519 key.
 *
 * The server stores only:
 *
 * - a one-time random challenge
 * - the registered app ID
 * - the trusted computer context
 * - expiry / consumption state
 *
 * No application private key is stored here.
 */

db.exec(`
  CREATE TABLE IF NOT EXISTS app_auth_proofs (
    app_proof_id TEXT PRIMARY KEY,

    challenge TEXT NOT NULL,

    credential_id TEXT NOT NULL,

    computer_device_id TEXT NOT NULL,
    computer_public_key TEXT NOT NULL,

    app_id TEXT NOT NULL,

    origin TEXT,

    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,

    status TEXT NOT NULL
      CHECK (
        status IN (
          'pending',
          'used',
          'expired'
        )
      ),

    used_at INTEGER,

    FOREIGN KEY (
      credential_id
    )
    REFERENCES credentials (
      credential_id
    )
    ON DELETE CASCADE,

    FOREIGN KEY (
      app_id
    )
    REFERENCES registered_apps (
      app_id
    )
    ON DELETE CASCADE
  );
`);

db.exec(`
  CREATE INDEX IF NOT EXISTS
    idx_app_auth_proof_app
  ON app_auth_proofs (
    app_id
  );
`);

db.exec(`
  CREATE INDEX IF NOT EXISTS
    idx_app_auth_proof_computer
  ON app_auth_proofs (
    computer_device_id
  );
`);

db.exec(`
  CREATE INDEX IF NOT EXISTS
    idx_app_auth_proof_status
  ON app_auth_proofs (
    status
  );
`);

db.exec(`
  CREATE INDEX IF NOT EXISTS
    idx_app_auth_proof_expires
  ON app_auth_proofs (
    expires_at
  );
`);

// ==================================================
// AUTHENTICATION SESSIONS
// ==================================================

db.exec(`
  CREATE TABLE IF NOT EXISTS auth_sessions (
    auth_id TEXT PRIMARY KEY,

    challenge TEXT NOT NULL,

    credential_id TEXT NOT NULL,
    computer_device_id TEXT NOT NULL,

    app_id TEXT NOT NULL,
    app_name TEXT NOT NULL,

    origin TEXT,

    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,

    status TEXT NOT NULL
      CHECK (
        status IN (
          'pending',
          'approved',
          'denied',
          'expired'
        )
      ),

    approved_at INTEGER,

    FOREIGN KEY (
      credential_id
    )
    REFERENCES credentials (
      credential_id
    )
    ON DELETE CASCADE
  );
`);

db.exec(`
  CREATE INDEX IF NOT EXISTS
    idx_auth_credential
  ON auth_sessions (
    credential_id
  );
`);

db.exec(`
  CREATE INDEX IF NOT EXISTS
    idx_auth_computer
  ON auth_sessions (
    computer_device_id
  );
`);

db.exec(`
  CREATE INDEX IF NOT EXISTS
    idx_auth_status
  ON auth_sessions (
    status
  );
`);

db.exec(`
  CREATE INDEX IF NOT EXISTS
    idx_auth_expires
  ON auth_sessions (
    expires_at
  );
`);

db.exec(`
  CREATE INDEX IF NOT EXISTS
    idx_auth_app
  ON auth_sessions (
    app_id
  );
`);

// ==================================================
// DESKTOP AUTHENTICATION PROOFS
// ==================================================

db.exec(`
  CREATE TABLE IF NOT EXISTS desktop_auth_proofs (
    proof_id TEXT PRIMARY KEY,

    challenge TEXT NOT NULL,

    credential_id TEXT NOT NULL,

    computer_device_id TEXT NOT NULL,
    computer_public_key TEXT NOT NULL,

    app_id TEXT NOT NULL,
    app_name TEXT NOT NULL,

    origin TEXT,

    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,

    status TEXT NOT NULL
      CHECK (
        status IN (
          'pending',
          'used',
          'expired'
        )
      ),

    used_at INTEGER,

    FOREIGN KEY (
      credential_id
    )
    REFERENCES credentials (
      credential_id
    )
    ON DELETE CASCADE
  );
`);

db.exec(`
  CREATE INDEX IF NOT EXISTS
    idx_desktop_proof_computer
  ON desktop_auth_proofs (
    computer_device_id
  );
`);

db.exec(`
  CREATE INDEX IF NOT EXISTS
    idx_desktop_proof_status
  ON desktop_auth_proofs (
    status
  );
`);

db.exec(`
  CREATE INDEX IF NOT EXISTS
    idx_desktop_proof_expires
  ON desktop_auth_proofs (
    expires_at
  );
`);

db.exec(`
  CREATE INDEX IF NOT EXISTS
    idx_desktop_proof_app
  ON desktop_auth_proofs (
    app_id
  );
`);


// ==================================================
// ORIGIN-BINDING MIGRATIONS
// ==================================================

/*
 * Existing development databases may already contain
 * these tables from before web-origin binding existed.
 *
 * CREATE TABLE IF NOT EXISTS does not add new columns,
 * so add nullable origin columns non-destructively.
 *
 * Native-app rows keep origin = NULL.
 * Web-app rows will carry the registered browser origin.
 */

type TableInfoRow = {
  name: string;
};

function ensureNullableTextColumn(
  tableName: string,
  columnName: string
) {
  const columns =
    db.prepare(
      `PRAGMA table_info(${tableName})`
    ).all() as TableInfoRow[];

  const exists =
    columns.some(
      (column) =>
        column.name ===
        columnName
    );

  if (!exists) {
    db.exec(
      `ALTER TABLE ${tableName} ADD COLUMN ${columnName} TEXT`
    );

    console.log(
      `✓ Added ${tableName}.${columnName}`
    );
  }
}

ensureNullableTextColumn(
  'app_auth_proofs',
  'origin'
);

ensureNullableTextColumn(
  'desktop_auth_proofs',
  'origin'
);

ensureNullableTextColumn(
  'auth_sessions',
  'origin'
);

// Preserve public phone approval evidence; never store a private key.
ensureNullableTextColumn(
  'auth_sessions',
  'approval_signature'
);

db.exec(`
  CREATE INDEX IF NOT EXISTS
    idx_app_auth_proof_origin
  ON app_auth_proofs (
    origin
  );
`);

db.exec(`
  CREATE INDEX IF NOT EXISTS
    idx_desktop_proof_origin
  ON desktop_auth_proofs (
    origin
  );
`);

db.exec(`
  CREATE INDEX IF NOT EXISTS
    idx_auth_origin
  ON auth_sessions (
    origin
  );
`);

// ==================================================
// READY
// ==================================================

console.log(
  `Keyless database ready: ${DATABASE_PATH}`
);
