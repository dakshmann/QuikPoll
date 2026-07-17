require("dotenv").config();

const express = require("express");
const http = require("http");
const { Server } = require("socket.io");
const { Pool } = require("pg");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");

// Loaded from .env — never hardcode secrets directly in source code that gets committed to Git.
const JWT_SECRET = process.env.JWT_SECRET;

const app = express();

// Basic abuse prevention: cap each IP to 30 requests per minute.
// This is a real, proportionate defense against simple bot/script vote-flooding —
// not bulletproof against a determined attacker, but stops the common case.
const limiter = rateLimit({
  windowMs: 60 * 1000,
  max: 30,
  message: { error: "Too many requests, slow down." }
});
app.use("/api/", limiter);
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: "*" } });

app.use(express.json());
app.use(express.static("public"));

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});

// --- AUTH: signup ---
app.post("/api/signup", async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password || password.length < 6) {
    return res.status(400).json({ error: "Username and a password (6+ chars) required." });
  }

  try {
    // Never store the raw password — hash it first. bcrypt is designed
    // specifically to be slow, which makes brute-forcing stolen hashes impractical.
    const passwordHash = await bcrypt.hash(password, 10);

    const result = await pool.query(
      "INSERT INTO users (username, password_hash) VALUES ($1, $2) RETURNING id, username",
      [username, passwordHash]
    );

    const user = result.rows[0];
    const token = jwt.sign({ userId: user.id, username: user.username }, JWT_SECRET, { expiresIn: "7d" });
    res.json({ token, username: user.username });
  } catch (err) {
    if (err.code === "23505") { // Postgres unique_violation
      return res.status(409).json({ error: "That username is already taken." });
    }
    console.error("Signup failed:", err);
    res.status(500).json({ error: "Something went wrong." });
  }
});

// --- AUTH: login ---
app.post("/api/login", async (req, res) => {
  const { username, password } = req.body;

  const result = await pool.query("SELECT * FROM users WHERE username = $1", [username]);
  const user = result.rows[0];

  // Deliberately vague error message — don't reveal whether it was the
  // username or password that was wrong. Prevents attackers from
  // enumerating which usernames exist on the system.
  if (!user) return res.status(401).json({ error: "Invalid username or password." });

  const passwordMatches = await bcrypt.compare(password, user.password_hash);
  if (!passwordMatches) return res.status(401).json({ error: "Invalid username or password." });

  const token = jwt.sign({ userId: user.id, username: user.username }, JWT_SECRET, { expiresIn: "7d" });
  res.json({ token, username: user.username });
});

// --- Middleware: verify JWT on protected routes ---
function requireAuth(req, res, next) {
  const authHeader = req.headers.authorization; // expects "Bearer <token>"
  const token = authHeader && authHeader.split(" ")[1];

  if (!token) return res.status(401).json({ error: "Login required." });

  jwt.verify(token, JWT_SECRET, (err, decoded) => {
    if (err) return res.status(403).json({ error: "Invalid or expired session." });
    req.userId = decoded.userId; // attach identity to the request for later use
    next();
  });
}

// Optional auth: attach userId if a valid token is present, but don't block the request either way.
// Used for poll creation, which anonymous users can still do.
function optionalAuth(req, res, next) {
  const authHeader = req.headers.authorization;
  const token = authHeader && authHeader.split(" ")[1];
  if (!token) return next();

  jwt.verify(token, JWT_SECRET, (err, decoded) => {
    if (!err) req.userId = decoded.userId;
    next();
  });
}

app.get("/api/polls/:id", async (req, res) => {
  const { id } = req.params;
  const poll = await pool.query("SELECT * FROM polls WHERE id = $1", [id]);
  const options = await pool.query("SELECT * FROM options WHERE poll_id = $1", [id]);
  res.json({ poll: poll.rows[0], options: options.rows });
});

// --- List polls owned by the logged-in user ---
app.get("/api/my-polls", requireAuth, async (req, res) => {
  const result = await pool.query(
    "SELECT * FROM polls WHERE owner_id = $1 ORDER BY created_at DESC",
    [req.userId]
  );
  res.json({ polls: result.rows });
});

// --- Delete a poll — only if the requester actually owns it ---
app.delete("/api/polls/:id", requireAuth, async (req, res) => {
  const { id } = req.params;

  // The WHERE clause checks BOTH the poll id AND ownership in one query.
  // If someone tries to delete a poll they don't own, this matches zero rows —
  // it fails silently as "not found" rather than leaking that the poll exists.
  const result = await pool.query(
    "DELETE FROM polls WHERE id = $1 AND owner_id = $2 RETURNING id",
    [id, req.userId]
  );

  if (result.rowCount === 0) {
    return res.status(404).json({ error: "Poll not found or you don't own it." });
  }
  res.json({ success: true });
});

// --- Create a new poll with custom question + options ---
app.post("/api/polls", requireAuth, async (req, res) => {
  const { question, options } = req.body;

  if (!question || !Array.isArray(options) || options.length < 2) {
    return res.status(400).json({ error: "Need a question and at least 2 options." });
  }

  try {
    // req.userId is set if they were logged in (via optionalAuth), otherwise null —
    // so anonymous poll creation still works exactly as before.
    const pollResult = await pool.query(
      "INSERT INTO polls (question, owner_id) VALUES ($1, $2) RETURNING id",
      [question, req.userId || null]
    );
    const pollId = pollResult.rows[0].id;

    for (const optionText of options) {
      await pool.query(
        "INSERT INTO options (poll_id, text) VALUES ($1, $2)",
        [pollId, optionText]
      );
    }

    res.json({ pollId });
  } catch (err) {
    console.error("Create poll failed:", err);
    res.status(500).json({ error: "Something went wrong." });
  }
});

io.on("connection", (socket) => {
  console.log("Connected:", socket.id);

  socket.on("joinPoll", (pollId) => {
    socket.join(`poll-${pollId}`);
  });

  socket.on("vote", async ({ pollId, optionId, token }) => {
    // Voting now requires a real logged-in session. We verify the JWT
    // server-side ourselves, rather than trusting a client-supplied ID,
    // so identity can't be spoofed by sending a different voterId.
    if (!token) {
      socket.emit("voteRejected", { reason: "Please log in to vote." });
      return;
    }

    let decoded;
    try {
      decoded = jwt.verify(token, JWT_SECRET);
    } catch (err) {
      socket.emit("voteRejected", { reason: "Your session expired — please log in again." });
      return;
    }

    const voterId = `user-${decoded.userId}`; // server-derived, not client-supplied

    try {
      // Step 1: try to record this vote in the "votes" ledger table.
      // ON CONFLICT DO NOTHING means: if (poll_id, voter_id) already exists,
      // silently skip the insert instead of throwing an error.
      const voteAttempt = await pool.query(
        `INSERT INTO votes (poll_id, voter_id, option_id)
         VALUES ($1, $2, $3)
         ON CONFLICT (poll_id, voter_id) DO NOTHING
         RETURNING id`,
        [pollId, voterId, optionId]
      );

      // Step 2: if RETURNING gave us NO row back, the insert was skipped —
      // meaning this voter already voted on this poll. Reject it.
      if (voteAttempt.rowCount === 0) {
        socket.emit("voteRejected", { reason: "You already voted on this poll." });
        return;
      }

      // Step 3: only NOW increment the count — we know this is a genuinely new vote.
      const result = await pool.query(
        "UPDATE options SET vote_count = vote_count + 1 WHERE id = $1 RETURNING *",
        [optionId]
      );

      io.to(`poll-${pollId}`).emit("voteUpdate", result.rows[0]);
    } catch (err) {
      console.error("Vote failed:", err);
    }
  });

  socket.on("disconnect", () => {});
});

const PORT = 3000;
server.listen(PORT, () => console.log(`Server running on http://localhost:${PORT}`));
