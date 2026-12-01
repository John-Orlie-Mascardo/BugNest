const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { once } = require('node:events');
const test = require('node:test');

require('dotenv').config({ path: path.resolve(__dirname, '../.env') });

const testDatabaseUrl = process.env.TEST_DATABASE_URL;
if (!testDatabaseUrl) {
  throw new Error('TEST_DATABASE_URL is required to run auth tests.');
}
if (testDatabaseUrl === process.env.DATABASE_URL) {
  throw new Error('TEST_DATABASE_URL must differ from DATABASE_URL.');
}

process.env.DATABASE_URL = testDatabaseUrl;

const pool = require('./db');
const app = require('./index');
const bcrypt = require('bcryptjs');
const migration = fs.readFileSync(
  path.resolve(__dirname, '../migrations/001_users.sql'),
  'utf8',
);

let server;
let baseUrl;

test.before(async () => {
  await pool.query(migration);
  server = app.listen(0);
  await once(server, 'listening');
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

test.beforeEach(async () => {
  await pool.query('TRUNCATE TABLE users RESTART IDENTITY CASCADE');
});

test.after(async () => {
  if (server) {
    await new Promise((resolve) => server.close(resolve));
  }
  await pool.end();
});

async function register(body) {
  const response = await fetch(`${baseUrl}/auth/register`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
  return { response, body: await response.json() };
}

test('registers user with a hashed password and default role', async () => {
  const { response, body } = await register({
    email: 'new-user@example.com',
    password: 'long-enough-password',
  });

  assert.equal(response.status, 201);
  assert.equal(Object.hasOwn(body, 'password_hash'), false);

  const { rows } = await pool.query(
    'SELECT email, password_hash, role FROM users WHERE email = $1',
    ['new-user@example.com'],
  );
  assert.equal(rows.length, 1);
  assert.notEqual(rows[0].password_hash, 'long-enough-password');
  assert.equal(await bcrypt.compare('long-enough-password', rows[0].password_hash), true);
  assert.equal(rows[0].role, 'user');
});

test('rejects duplicate email', async () => {
  const input = { email: 'duplicate@example.com', password: 'long-enough-password' };
  assert.equal((await register(input)).response.status, 201);
  assert.equal((await register(input)).response.status, 409);
});

test('rejects passwords shorter than eight characters', async () => {
  const { response } = await register({
    email: 'short-password@example.com',
    password: 'short7',
  });
  assert.equal(response.status, 400);
});
