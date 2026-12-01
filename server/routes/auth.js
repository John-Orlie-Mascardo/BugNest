const express = require('express');
const bcrypt = require('bcryptjs');
const pool = require('../db');

const router = express.Router();

router.post('/register', async (req, res) => { // Handle user registration requests
  const { email, password } = req.body || {};
  if (typeof email !== 'string' || !email.trim() || typeof password !== 'string' || password.length < 8) {
    return res.status(400).json({ error: 'Email and a password of at least 8 characters are required.' });
  }

  try { // Hash the password and insert the new user into the database, returning the user's id, email, and role
    const passwordHash = await bcrypt.hash(password, 10);
    const { rows } = await pool.query(
      'INSERT INTO users (email, password_hash) VALUES ($1, $2) RETURNING id, email, role',
      [email, passwordHash],
    );
    return res.status(201).json(rows[0]);
  } catch (error) { // Handle errors, including duplicate email registration attempts 
    if (error.code === '23505') {
      return res.status(409).json({ error: 'Email is already registered.' });
    }
    console.error('User registration failed:', error);
    return res.status(500).json({ error: 'Registration failed.' });
  }
});

module.exports = router;
