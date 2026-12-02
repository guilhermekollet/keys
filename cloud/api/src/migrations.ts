/**
 * The schema, one entry per migration (never edited once shipped: add the next one). The server
 * holds what devices seal (versions, device lists, envelopes, deliveries) as the JSON they sent,
 * with the few header fields it checks the chain with pulled out beside it, and each device's
 * public signing key, which everything it writes must be signed with.
 */
export const migrations: string[][] = [
  [
    `CREATE TABLE accounts (
      id uuid PRIMARY KEY,
      email text NOT NULL UNIQUE,
      server_salt bytea NOT NULL,
      iterations integer NOT NULL,
      login_salt bytea NOT NULL,
      login_hash bytea NOT NULL,
      totp_secret bytea NOT NULL,
      totp_last_step bigint NOT NULL DEFAULT 0,
      -- Authenticator codes tried (after a right login secret) since totp_window began.
      totp_attempts integer NOT NULL DEFAULT 0,
      totp_window timestamptz NOT NULL DEFAULT now(),
      created_at timestamptz NOT NULL DEFAULT now()
    )`,
    `CREATE TABLE signups (
      account_id uuid PRIMARY KEY,
      email text NOT NULL,
      server_salt bytea NOT NULL,
      totp_secret bytea NOT NULL,
      expires_at timestamptz NOT NULL
    )`,
    `CREATE TABLE devices (
      account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
      device_id uuid NOT NULL,
      signing_key bytea NOT NULL,
      -- The newest vault version this device says it holds: older ones no device still needs go.
      vault_seen bigint NOT NULL DEFAULT 0,
      added_at timestamptz NOT NULL DEFAULT now(),
      PRIMARY KEY (account_id, device_id),
      UNIQUE (account_id, signing_key)
    )`,
    `CREATE TABLE sessions (
      id uuid PRIMARY KEY,
      account_id uuid NOT NULL,
      device_id uuid NOT NULL,
      token_hash bytea NOT NULL UNIQUE,
      created_at timestamptz NOT NULL DEFAULT now(),
      last_seen_at timestamptz NOT NULL DEFAULT now(),
      expires_at timestamptz NOT NULL,
      FOREIGN KEY (account_id, device_id) REFERENCES devices(account_id, device_id) ON DELETE CASCADE
    )`,
    `CREATE INDEX sessions_account ON sessions (account_id)`,
    `CREATE TABLE envelopes (
      account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
      position integer NOT NULL,
      method text NOT NULL,
      key_epoch bigint NOT NULL,
      body text NOT NULL,
      PRIMARY KEY (account_id, position)
    )`,
    `CREATE TABLE vault_versions (
      account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
      version bigint NOT NULL,
      hash bytea NOT NULL,
      key_epoch bigint NOT NULL,
      size integer NOT NULL,
      body text NOT NULL,
      created_at timestamptz NOT NULL DEFAULT now(),
      PRIMARY KEY (account_id, version)
    )`,
    `CREATE TABLE device_lists (
      account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
      version bigint NOT NULL,
      hash bytea NOT NULL,
      key_epoch bigint NOT NULL,
      size integer NOT NULL,
      body text NOT NULL,
      created_at timestamptz NOT NULL DEFAULT now(),
      PRIMARY KEY (account_id, version)
    )`,
    `CREATE TABLE deliveries (
      id uuid PRIMARY KEY,
      account_id uuid NOT NULL,
      recipient_id uuid NOT NULL,
      size integer NOT NULL,
      body text NOT NULL,
      created_at timestamptz NOT NULL DEFAULT now(),
      FOREIGN KEY (account_id, recipient_id) REFERENCES devices(account_id, device_id) ON DELETE CASCADE
    )`,
    `CREATE INDEX deliveries_recipient ON deliveries (account_id, recipient_id)`,
    `CREATE TABLE pairing_channels (
      id uuid PRIMARY KEY,
      account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
      opener_session uuid NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
      token_hash bytea NOT NULL,
      commitment text,
      challenge text,
      request text,
      delivery text,
      expires_at timestamptz NOT NULL
    )`,
  ],
];
