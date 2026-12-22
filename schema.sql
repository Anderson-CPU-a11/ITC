-- Ejecutar una sola vez:  npx wrangler d1 execute itc_ruleta --remote --file=schema.sql
CREATE TABLE IF NOT EXISTS config (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS players (
  id TEXT PRIMARY KEY,            -- 'g:<google sub>' o 'd:<id de dispositivo>'
  kind TEXT NOT NULL,
  email TEXT,
  next_at INTEGER NOT NULL DEFAULT 0,
  spins INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS spins (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ticket TEXT NOT NULL UNIQUE,    -- id unico de verificacion (ITC-XXXX-XXXX)
  player_id TEXT NOT NULL,
  google_sub TEXT,
  email TEXT,
  device_id TEXT NOT NULL,
  at INTEGER NOT NULL,
  result TEXT NOT NULL,           -- p1 | p2 | p3 | none
  prize TEXT,
  code TEXT,
  claimed INTEGER NOT NULL DEFAULT 0,
  claimed_at INTEGER,
  claimed_by TEXT
);
CREATE INDEX IF NOT EXISTS spins_player ON spins(player_id, at DESC);
CREATE INDEX IF NOT EXISTS spins_result ON spins(result, at DESC);
INSERT OR IGNORE INTO config(k,v) VALUES ('probs','{"p1":5,"p2":7,"p3":10,"none":78}'),('enabled','1');
