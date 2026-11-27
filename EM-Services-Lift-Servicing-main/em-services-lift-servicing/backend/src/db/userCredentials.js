const bcrypt = require('bcryptjs');
const db = require('./sqlite');

const COLS = 'id, email, role, created_at, updated_at'; // never expose password_hash

const create = ({ email, password, role = 'Staff' }) => {
  const hash = bcrypt.hashSync(password, 10);
  const r = db
    .prepare('INSERT INTO user_credentials (email, password_hash, role) VALUES (?, ?, ?)')
    .run(email, hash, role);
  return getById(Number(r.lastInsertRowid));
};

const getById = (id) => db.prepare(`SELECT ${COLS} FROM user_credentials WHERE id = ?`).get(id);
const list = () => db.prepare(`SELECT ${COLS} FROM user_credentials ORDER BY id`).all();

const update = (id, { email, password, role }) => {
  const cur = db.prepare('SELECT * FROM user_credentials WHERE id = ?').get(id);
  if (!cur) return null;
  db.prepare(
    `UPDATE user_credentials SET email = ?, password_hash = ?, role = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`
  ).run(
    email ?? cur.email,
    password ? bcrypt.hashSync(password, 10) : cur.password_hash,
    role ?? cur.role,
    id
  );
  return getById(id);
};

const remove = (id) => db.prepare('DELETE FROM user_credentials WHERE id = ?').run(id).changes > 0;

// Returns the user (without hash) if credentials match, else null.
const verify = (email, password) => {
  const row = db.prepare('SELECT * FROM user_credentials WHERE email = ?').get(email);
  if (!row || !bcrypt.compareSync(password, row.password_hash)) return null;
  return getById(row.id);
};

module.exports = { create, getById, list, update, remove, verify };
