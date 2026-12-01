const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { once } = require('node:events');
const test = require('node:test');

require('dotenv').config({ path: path.resolve(__dirname, '../.env') });

const testDatabaseUrl = process.env.TEST_DATABASE_URL; // Get the test database URL from the environment variable
if (!testDatabaseUrl) {
  throw new Error('TEST_DATABASE_URL is required to run auth tests.'); // Throw an error if the test database URL is not set in the environment variable
}
if (testDatabaseUrl === process.env.DATABASE_URL) {
  throw new Error('TEST_DATABASE_URL must differ from DATABASE_URL.'); // Throw an error if the test database URL is the same as the production database URL to prevent accidental data loss
}

process.env.DATABASE_URL = testDatabaseUrl; // Set the database URL to the test database URL

const pool = require('./db'); // Import the database connection pool from the db.js file
const app = require('./index'); // Import the Express application from the index.js file
const bcrypt = require('bcryptjs'); // Import the bcryptjs library for password hashing
const migration = fs.readFileSync(
  path.resolve(__dirname, '../migrations/001_users.sql'), // Read the SQL migration file for creating the users table
  'utf8',
);

let server; 
let baseUrl;

test.before(async () => { // Before running the tests, set up the test database and start the server
  await pool.query(migration);
  server = app.listen(0);
  await once(server, 'listening');
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

test.beforeEach(async () => { // Before each test, truncate the users table to ensure a clean state for testing
  await pool.query('TRUNCATE TABLE users RESTART IDENTITY CASCADE');
});

test.after(async () => { // After running the tests, close the server and end the database connection pool
  if (server) {
    await new Promise((resolve) => server.close(resolve));
  }
  await pool.end();
});

async function register(body) { // Helper function to send a POST request to the /auth/register endpoint with the provided request body
  const response = await fetch(`${baseUrl}/auth/register`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
  return { response, body: await response.json() };
}

test('registers user with a hashed password and default role', async () => { // Test that a new user can be registered with a hashed password and default role
  const { response, body } = await register({
    email: 'new-user@example.com',
    password: 'long-enough-password',
  });

  assert.equal(response.status, 201); // Assert that the response status is 201 Created
  assert.equal(Object.hasOwn(body, 'password_hash'), false); // Assert that the response body does not contain the password hash

  const { rows } = await pool.query( // Query the database to check that the user was created with a hashed password and default role
    'SELECT email, password_hash, role FROM users WHERE email = $1',
    ['new-user@example.com'],
  );
  assert.equal(rows.length, 1);
  assert.notEqual(rows[0].password_hash, 'long-enough-password');
  assert.equal(await bcrypt.compare('long-enough-password', rows[0].password_hash), true);
  assert.equal(rows[0].role, 'user');
});

test('rejects duplicate email', async () => { // Test that registering a user with a duplicate email address is rejected
  const input = { email: 'duplicate@example.com', password: 'long-enough-password' };
  assert.equal((await register(input)).response.status, 201);
  assert.equal((await register(input)).response.status, 409);
});

test('rejects passwords shorter than eight characters', async () => { // Test that registering a user with a password shorter than eight characters is rejected
  const { response } = await register({
    email: 'short-password@example.com',
    password: 'short7',
  });
  assert.equal(response.status, 400);
});
