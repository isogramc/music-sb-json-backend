require("dotenv").config();
const crypto = require("crypto");
const jsonServer = require("json-server");
const morgan = require("morgan");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");

const server = jsonServer.create();
const router = jsonServer.router("db.json");
const middlewares = jsonServer.defaults();
const db = router.db;
const PORT = process.env.PORT || 5005;

// Set JWT_SECRET in the environment (e.g. on Render). Without it a random one is
// generated on every start, which logs everybody out when the server restarts.
let JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) {
  JWT_SECRET = crypto.randomBytes(32).toString("hex");
  console.warn("JWT_SECRET is not set - using a temporary secret. Users will be logged out on restart.");
}
const TOKEN_TTL = "7d";
const MIN_PASSWORD_LENGTH = 6;

// Old front-end versions stored hex(password + this salt) or the plain password.
const LEGACY_SALT = "1994ilovechocolate";
const toHex = (str) => Buffer.from(str, "latin1").toString("hex");
const isBcrypt = (s) => typeof s === "string" && /^\$2[aby]\$\d{2}\$/.test(s);

const publicUser = ({ password, ...rest }) => rest;

// ---------- Starter songs for new accounts (edit seed/starter-data.json) ----------
const STARTER = require("./seed/starter-data.json");

function addStarterSongs(userId) {
  for (const { tracks = [], ...song } of STARTER.songs) {
    const created = db.get("songs").insert({ ...song, userId }).write();
    for (const track of tracks) {
      const times = track.times || track.notes.map((_, i) => i * 0.5);
      db.get("tracks")
        .insert({
          instructions: track.instructions || "",
          notes: track.notes,
          times,
          duration: times[times.length - 1] + 0.5,
          songId: created.id,
          isChallenge: false,
          challengeGame: null,
          solutionCg: [],
          solved: false,
        })
        .write();
    }
  }
}
const signToken = (user) => jwt.sign({ sub: user.id }, JWT_SECRET, { expiresIn: TOKEN_TTL });
const findUserByEmail = (email) =>
  db.get("users").find((u) => String(u.email || "").toLowerCase() === email).value();
const findById = (collection, id) =>
  db.get(collection).find((item) => String(item.id) === String(id)).value();
const ownsSong = (songId, userId) => {
  const song = findById("songs", songId);
  return Boolean(song) && String(song.userId) === String(userId);
};

async function checkPassword(user, password) {
  if (!user || !user.password) return false;
  if (isBcrypt(user.password)) return bcrypt.compare(password, user.password);
  // Legacy formats: upgrade to bcrypt on a successful login.
  const legacyMatch = user.password === password || user.password === toHex(password + LEGACY_SALT);
  if (legacyMatch) {
    const hash = await bcrypt.hash(password, 10);
    db.get("users").find({ id: user.id }).assign({ password: hash }).write();
  }
  return legacyMatch;
}

server.use(middlewares); // includes CORS
server.use(morgan("dev"));
server.use(jsonServer.bodyParser);

// ---------- Auth ----------
server.post("/auth/signup", async (req, res) => {
  const { email, password, fullName, image } = req.body || {};
  const cleanEmail = String(email || "").trim().toLowerCase();
  const name = String(fullName || "").trim();
  if (!cleanEmail || !password || !name) {
    return res.status(400).json({ message: "Email, name and password are required." });
  }
  if (String(password).length < MIN_PASSWORD_LENGTH) {
    return res.status(400).json({ message: `Password must be at least ${MIN_PASSWORD_LENGTH} characters.` });
  }
  if (findUserByEmail(cleanEmail)) {
    return res.status(409).json({ message: "An account with this email already exists." });
  }
  const hash = await bcrypt.hash(String(password), 10);
  const user = db
    .get("users")
    .insert({ email: cleanEmail, fullName: name, image: String(image || ""), password: hash })
    .write();
  try {
    addStarterSongs(user.id);
  } catch (err) {
    console.error("Couldn't add starter songs:", err); // the account itself is still created
  }
  res.status(201).json({ user: publicUser(user), token: signToken(user) });
});

server.post("/auth/login", async (req, res) => {
  const { email, password } = req.body || {};
  const user = findUserByEmail(String(email || "").trim().toLowerCase());
  const ok = await checkPassword(user, String(password || ""));
  if (!ok) return res.status(401).json({ message: "Incorrect email or password." });
  res.json({ user: publicUser(findById("users", user.id)), token: signToken(user) });
});

function requireAuth(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : null;
  try {
    req.auth = jwt.verify(token, JWT_SECRET);
    if (!findById("users", req.auth.sub)) throw new Error("unknown user");
    next();
  } catch {
    res.status(401).json({ message: "Please log in again." });
  }
}

server.get("/auth/me", requireAuth, (req, res) => {
  res.json({ user: publicUser(findById("users", req.auth.sub)) });
});

// Lets an existing account with no songs pick up the example songs too.
server.post("/starter-songs", requireAuth, (req, res) => {
  const hasSongs = db.get("songs").some((s) => String(s.userId) === String(req.auth.sub)).value();
  if (hasSongs) return res.status(409).json({ message: "You already have songs." });
  addStarterSongs(req.auth.sub);
  res.status(201).json({ message: "Example songs added." });
});

// ---------- Protect the generic REST routes ----------
// User records are only reachable through /auth.
server.use("/users", (req, res) => res.status(403).json({ message: "Not available." }));

const forbid = (res) => res.status(403).json({ message: "You can only change your own songs and tracks." });

server.use((req, res, next) => {
  if (req.method === "GET" || req.method === "HEAD" || req.method === "OPTIONS") return next();
  requireAuth(req, res, () => {
    const userId = req.auth.sub;
    const [, resource, id] = req.path.split("/");

    if (resource === "songs") {
      if (req.method !== "POST" && !ownsSong(id, userId)) return forbid(res);
      if (req.body) req.body.userId = userId; // also stops PUT from dropping the owner
      return next();
    }

    if (resource === "tracks") {
      if (req.method === "POST") return ownsSong(req.body?.songId, userId) ? next() : forbid(res);
      const track = findById("tracks", id);
      if (!track || !ownsSong(track.songId, userId)) return forbid(res);
      if (req.body && req.body.songId !== undefined && !ownsSong(req.body.songId, userId)) return forbid(res);
      return next();
    }

    return forbid(res); // everything else is read-only
  });
});

// Never send passwords or emails through the generic routes (including ?_expand=user).
const strip = (value) => {
  if (Array.isArray(value)) return value.map(strip);
  if (value && typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (k !== "password" && k !== "email") out[k] = strip(v);
    }
    return out;
  }
  return value;
};
router.render = (req, res) => res.jsonp(strip(res.locals.data));

server.use(router);

server.listen(PORT, () => {
  console.log(`JSON Server is running at port ${PORT}`);
});
