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

// Better durability/concurrency for the MVP.
db.pragma(
  'journal_mode = WAL'
);

// Enforce SQLite foreign keys.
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

// ==================================================
// DESKTOP AUTHENTICATION PROOFS
// ==================================================

/*
 * Before a trusted computer can create
 * a phone sign-in request, the server
 * will issue it a one-time challenge.
 *
 * The computer must sign the challenge
 * with the private Ed25519 key created
 * when the desktop identity was made.
 *
 * A proof can only be used once.
 */

db.exec(`
  CREATE TABLE IF NOT EXISTS desktop_auth_proofs (
    proof_id TEXT PRIMARY KEY,

    challenge TEXT NOT NULL,

    credential_id TEXT NOT NULL,

    computer_device_id TEXT NOT NULL,
    computer_public_key TEXT NOT NULL,

    app_id TEXT NOT NULL,
    app_name TEXT NOT NULL,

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

// ==================================================
// READY
// ==================================================

console.log(
  `Keyless database ready: ${DATABASE_PATH}`
);