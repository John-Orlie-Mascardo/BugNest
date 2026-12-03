const { Pool } = require("pg");

const pool = new Pool({ connectionString: process.env.DATABASE_URL }); // Create a new PostgreSQL connection pool using the connection string from the environment variable

pool.on("error", (error) =>
  console.error("Unexpected database pool error:", error),
); // Handle unexpected errors on the database connection pool

module.exports = pool;
