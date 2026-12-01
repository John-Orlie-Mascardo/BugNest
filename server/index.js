const path = require('node:path');
const express = require('express');
require('dotenv').config({ path: path.resolve(__dirname, '../.env') });

const pool = require('./db');
const app = express();

app.use(express.json());
app.use('/auth', require('./routes/auth')); 

app.get('/health', async (_req, res) => {
  try {
    await pool.query('SELECT 1'); // Handle database health check
    res.status(200).json({ db: 'ok' });
  } catch (error) {
    console.error('Database health check failed:', error.message); // Handle database health check error
    res.status(500).json({ db: 'error' });
  }
});

if (require.main === module) {
  app.listen(process.env.PORT || 3000); // Start the server only if this file is run directly in port 3000
}

module.exports = app;
