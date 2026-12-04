const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const express = require("express");
const { once } = require("node:events");
const test = require("node:test");

process.env.JWT_SECRET = "test-only-require-auth-secret";
const requireAuth = require("./middleware/requireAuth");
const app = express();
app.get("/protected", requireAuth, (req, res) => {
  res.json({ id: req.user.id, role: req.user.role });
}); // Create a test Express app with a protected route that uses the requireAuth middleware to authenticate requests and return the authenticated user's id and role in the response

let baseUrl;
let server;

test.before(async () => {
  server = app.listen(0, "127.0.0.1");
  await once(server, "listening");
  baseUrl = `http://127.0.0.1:${server.address().port}/protected`;
}); // Before running the tests, start the test server and set the base URL for the protected route

test.after(async () => {
  await new Promise((resolve) => server.close(resolve));
}); // After running the tests, close the test server

test("rejects requests without a bearer token", async () => {
  const response = await fetch(baseUrl);
  assert.equal(response.status, 401);
  assert.deepEqual(await response.json(), { error: "Unauthorized" });
}); // Test that requests without a bearer token are rejected with a 401 Unauthorized response

test("rejects malformed tokens and tokens with invalid signatures", async () => {
  const malformedResponse = await fetch(baseUrl, {
    headers: { authorization: "Bearer not-a-jwt" },
  });
  assert.equal(malformedResponse.status, 401);
  assert.deepEqual(await malformedResponse.json(), { error: "Unauthorized" });

  const token = await createToken({
    sub: "user-id",
    role: "user",
    exp: Math.floor(Date.now() / 1000) + 3600,
  });
  const invalidSignature = `${token.slice(0, -1)}${token.endsWith("a") ? "b" : "a"}`;
  const signatureResponse = await fetch(baseUrl, {
    headers: { authorization: `Bearer ${invalidSignature}` },
  });
  assert.equal(signatureResponse.status, 401);
  assert.deepEqual(await signatureResponse.json(), { error: "Unauthorized" });

  const wrongAlgorithm = await createToken(
    {
      sub: "user-id",
      role: "user",
      exp: Math.floor(Date.now() / 1000) + 3600,
    },
    { alg: "HS512", typ: "JWT" },
  );
  const algorithmResponse = await fetch(baseUrl, {
    headers: { authorization: `Bearer ${wrongAlgorithm}` },
  });
  assert.equal(algorithmResponse.status, 401);
  assert.deepEqual(await algorithmResponse.json(), { error: "Unauthorized" });
}); // Test that requests with malformed tokens, tokens with invalid signatures, and tokens with the wrong algorithm are rejected with a 401 Unauthorized response

test("rejects expired tokens", async () => {
  const token = await createToken({
    sub: "user-id",
    role: "user",
    exp: Math.floor(Date.now() / 1000) - 1,
  });
  const response = await fetch(baseUrl, {
    headers: { authorization: `Bearer ${token}` },
  });
  assert.equal(response.status, 401);
  assert.deepEqual(await response.json(), { error: "Unauthorized" });
}); // Test that requests with expired tokens are rejected with a 401 Unauthorized response

test("rejects tokens without an expiration claim", async () => {
  const token = await createToken({ sub: "user-id", role: "user" });
  const response = await fetch(baseUrl, {
    headers: { authorization: `Bearer ${token}` },
  });
  assert.equal(response.status, 401);
  assert.deepEqual(await response.json(), { error: "Unauthorized" });
}); // Test that a correctly signed token without exp is rejected

test("rejects tokens with malformed expiration claims", async () => {
  for (const exp of ["not-a-timestamp", null]) {
    const token = await createToken({ sub: "user-id", role: "user", exp });
    const response = await fetch(baseUrl, {
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(response.status, 401);
    assert.deepEqual(await response.json(), { error: "Unauthorized" });
  }
}); // Test that non-numeric exp claims receive the generic unauthorized response

test("rejects tokens without string subject and role claims", async () => {
  const invalidPayloads = [
    { sub: 17, role: "user" },
    { sub: "user-id", role: null },
  ];
  for (const payload of invalidPayloads) {
    const token = await createToken(payload);
    const response = await fetch(baseUrl, {
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(response.status, 401);
    assert.deepEqual(await response.json(), { error: "Unauthorized" });
  }
}); // Test that requests with tokens that have non-string subject and role claims are rejected with a 401 Unauthorized response

test("sets the authenticated user and reaches the protected route", async () => {
  const token = await createToken({
    sub: "user-id",
    role: "admin",
    exp: Math.floor(Date.now() / 1000) + 3600,
  });
  const response = await fetch(baseUrl, {
    headers: { authorization: `Bearer ${token}` },
  });
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { id: "user-id", role: "admin" });
}); // Test that requests with valid tokens are authenticated and reach the protected route, returning the authenticated user's id and role in the response

test("returns a server error when JWT_SECRET is not configured", async () => {
  const secret = process.env.JWT_SECRET;
  delete process.env.JWT_SECRET;
  try {
    const response = await fetch(baseUrl);
    assert.equal(response.status, 500);
    assert.deepEqual(await response.json(), {
      error: "Authentication is not configured.",
    });
  } finally {
    process.env.JWT_SECRET = secret;
  }
}); // Test that requests return a 500 Internal Server Error response when the JWT_SECRET environment variable is not configured, and restore the original value of JWT_SECRET after the test

async function createToken(payload, header = { alg: "HS256", typ: "JWT" }) {
  const encodedHeader = Buffer.from(JSON.stringify(header)).toString(
    "base64url",
  );
  const encodedPayload = Buffer.from(JSON.stringify(payload)).toString(
    "base64url",
  );
  const unsignedToken = `${encodedHeader}.${encodedPayload}`;
  const key = await crypto.webcrypto.subtle.importKey(
    "raw",
    Buffer.from(process.env.JWT_SECRET),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signature = await crypto.webcrypto.subtle.sign(
    "HMAC",
    key,
    Buffer.from(unsignedToken),
  );
  return `${unsignedToken}.${Buffer.from(signature).toString("base64url")}`;
} // Helper function to create a signed JWT with the given payload and header, using the JWT_SECRET environment variable as the secret key
