const express = require("express");
const bcrypt = require("bcryptjs");
const crypto = require("node:crypto");
const pool = require("../db");

const DUMMY_PASSWORD_HASH =
  "$2a$10$Lklx4ziAdGwwKYBrY7gHuupB9FocIkHJZ5xGtFAl4ZdBTGk5JFfU2";

const router = express.Router();

router.post("/login", async (req, res) => {
  const { email, password } = req.body || {};
  const secret = process.env.JWT_SECRET;
  if (!secret) {
    return res.status(500).json({ error: "Authentication is not configured." });
  }
  if (typeof email !== "string" || typeof password !== "string") {
    return res.status(401).json({ error: "Invalid email or password." });
  } // Check if the email and password are valid strings, returning a 401 Unauthorized response if not

  try {
    const { rows } = await pool.query(
      "SELECT id, email, password_hash, role FROM users WHERE email = $1",
      [email],
    );
    const user = rows[0];
    const passwordMatches = await bcrypt.compare(
      password,
      user ? user.password_hash : DUMMY_PASSWORD_HASH,
    );
    if (!user || !passwordMatches) {
      return res.status(401).json({ error: "Invalid email or password." });
    } // Check if the user exists and if the password matches the hashed password in the database, returning a 401 Unauthorized response if not

    const issuedAt = Math.floor(Date.now() / 1000);
    const header = Buffer.from(
      JSON.stringify({ alg: "HS256", typ: "JWT" }),
    ).toString("base64url");
    const payload = Buffer.from(
      JSON.stringify({
        sub: String(user.id),
        email: user.email,
        role: user.role,
        iat: issuedAt,
        exp: issuedAt + 3600,
      }),
    ).toString("base64url");
    const unsignedToken = `${header}.${payload}`;
    const signingKey = await crypto.webcrypto.subtle.importKey(
      "raw",
      Buffer.from(secret),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"],
    );
    const signed = await crypto.webcrypto.subtle.sign(
      "HMAC",
      signingKey,
      Buffer.from(unsignedToken),
    );
    const signature = Buffer.from(signed).toString("base64url"); // Create a signed JWT using the user's id, email, role, issued at time, and expiration time, returning it in the response

    return res.status(200).json({ token: `${unsignedToken}.${signature}` });
  } catch (error) {
    console.error("User login failed:", error);
    return res.status(500).json({ error: "Login failed." });
  } // Handle errors, returning a 500 Internal Server Error response if the login process fails
});

router.post("/register", async (req, res) => {
  // Handle user registration requests
  const { email, password } = req.body || {};
  if (
    typeof email !== "string" ||
    !email.trim() ||
    typeof password !== "string" ||
    password.length < 8
  ) {
    return res
      .status(400)
      .json({
        error: "Email and a password of at least 8 characters are required.",
      });
  }

  try {
    // Hash the password and insert the new user into the database, returning the user's id, email, and role
    const passwordHash = await bcrypt.hash(password, 10);
    const { rows } = await pool.query(
      "INSERT INTO users (email, password_hash) VALUES ($1, $2) RETURNING id, email, role",
      [email, passwordHash],
    );
    return res.status(201).json(rows[0]);
  } catch (error) {
    // Handle errors, including duplicate email registration attempts
    if (error.code === "23505") {
      return res.status(409).json({ error: "Email is already registered." });
    }
    console.error("User registration failed:", error);
    return res.status(500).json({ error: "Registration failed." });
  }
});

module.exports = router;
