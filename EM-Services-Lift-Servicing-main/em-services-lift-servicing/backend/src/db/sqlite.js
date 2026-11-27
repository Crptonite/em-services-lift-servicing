// SQLite database (Node's built-in node:sqlite - no native dependency to install).
const { DatabaseSync } = require('node:sqlite');
const path = require('path');

const dbPath = process.env.SQLITE_PATH || path.join(__dirname, '..', '..', 'data', 'app.sqlite');
if (dbPath !== ':memory:') require('fs').mkdirSync(path.dirname(dbPath), { recursive: true });

const db = new DatabaseSync(dbPath);
db.exec(`
  PRAGMA journal_mode = WAL;
  CREATE TABLE IF NOT EXISTS user_credentials (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE CHECK (email LIKE '%_@_%.__%'),
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'Staff' CHECK (role IN ('Master','Admin','Staff')),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
`);

module.exports = db;
