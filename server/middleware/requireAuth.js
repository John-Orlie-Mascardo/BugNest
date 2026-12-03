const crypto = require("node:crypto");

function requireAuth(req, res, next) { // Middleware function to require authentication for protected routes
  const authorization = req.get("authorization");
  const match = authorization && authorization.match(/^Bearer\s+(\S+)$/i);
  const secret = process.env.JWT_SECRET;
  if (!secret) {
    return res.status(500).json({ error: "Authentication is not configured." });
  }
  if (!match) {
    return res.status(401).json({ error: "Unauthorized" });
  } // Check if the authorization header is present and matches the expected format, returning a 401 Unauthorized response if not

  const parts = match[1].split(".");
  if (
    parts.length !== 3 ||
    !parts.every((part) => /^[A-Za-z0-9_-]+$/.test(part))
  ) {
    return res.status(401).json({ error: "Unauthorized" });
  } // Check if the token has three parts and if each part is a valid base64url string, returning a 401 Unauthorized response if not

  let header;
  let payload;
  try {
    header = JSON.parse(Buffer.from(parts[0], "base64url").toString());
    payload = JSON.parse(Buffer.from(parts[1], "base64url").toString());
  } catch {
    return res.status(401).json({ error: "Unauthorized" });
  }
  if (
    !header ||
    header.alg !== "HS256" ||
    !payload ||
    typeof payload !== "object" ||
    Array.isArray(payload)
  ) {
    return res.status(401).json({ error: "Unauthorized" });
  }
  if (typeof payload.sub !== "string" || typeof payload.role !== "string") {
    return res.status(401).json({ error: "Unauthorized" });
  }
  if (
    payload.exp !== undefined &&
    (typeof payload.exp !== "number" ||
      !Number.isFinite(payload.exp) ||
      Math.floor(Date.now() / 1000) >= payload.exp)
  ) {
    return res.status(401).json({ error: "Unauthorized" });
  } //  Check if the header and payload are valid, returning a 401 Unauthorized response if not. Also check if the token has expired, returning a 401 Unauthorized response if it has.

  return crypto.webcrypto.subtle // 
    .importKey(
      "raw",
      Buffer.from(secret),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["verify"],
    )
    .then(async (key) => {
      const valid = await crypto.webcrypto.subtle.verify(
        "HMAC",
        key,
        Buffer.from(parts[2], "base64url"),
        Buffer.from(`${parts[0]}.${parts[1]}`),
      );
      if (!valid) {
        return res.status(401).json({ error: "Unauthorized" });
      }
      req.user = { id: payload.sub, role: payload.role };
      return next();
    })
    .catch(() => res.status(401).json({ error: "Unauthorized" }));  // Verify the signature of the token using the secret key, returning a 401 Unauthorized response if the signature is invalid. If the signature is valid, set the authenticated user on the request object and call the next middleware function.
}

module.exports = requireAuth;
