import Database from 'better-sqlite3';
import fs from 'node:fs';
import path from 'node:path';

const dataDirectory =
  path.resolve(process.cwd(), 'data');

if (!fs.existsSync(dataDirectory)) {
  fs.mkdirSync(dataDirectory, {
    recursive: true,
  });
}

const databasePath =
  path.join(
    dataDirectory,
    'keyless.db'
  );

export const db =
  new Database(databasePath);

db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

db.exec(`
  CREATE TABLE IF NOT EXISTS credentials (
    credential_id TEXT PRIMARY KEY,
    public_key TEXT NOT NULL,
    device_name TEXT NOT NULL,
    created_at INTEGER NOT NULL
  );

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

    credential_id TEXT
  );

  /*
   * Real Keyless sign-in requests.
   *
   * Example:
   *
   * DemoApp on Mustafa's PC
   *      ↓
   * backend creates auth request
   *      ↓
   * phone receives request
   *      ↓
   * biometric verification
   *      ↓
   * phone signs challenge
   *      ↓
   * backend marks request approved
   */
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

  CREATE INDEX IF NOT EXISTS idx_pairing_status
    ON pairing_sessions(status);

  CREATE INDEX IF NOT EXISTS idx_pairing_expires
    ON pairing_sessions(expires_at);

  CREATE INDEX IF NOT EXISTS idx_trusted_computer
    ON trusted_computers(computer_device_id);

  CREATE INDEX IF NOT EXISTS idx_auth_credential
    ON auth_sessions(credential_id);

  CREATE INDEX IF NOT EXISTS idx_auth_computer
    ON auth_sessions(computer_device_id);

  CREATE INDEX IF NOT EXISTS idx_auth_status
    ON auth_sessions(status);

  CREATE INDEX IF NOT EXISTS idx_auth_expires
    ON auth_sessions(expires_at);
`);

console.log(
  `Keyless database ready: ${databasePath}`
);