import "dotenv/config";
import express from "express";
import http from "http";
import cors from "cors";
import mongoose from "mongoose";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import { Server } from "socket.io";

/* ------------------------------------------------------------------ */
/* Config                                                              */
/* ------------------------------------------------------------------ */
const PORT = process.env.PORT || 5050;
const MONGODB_URI = process.env.MONGODB_URI || process.env.MONGO_URL;
const JWT_SECRET = process.env.JWT_SECRET;
// Optional: comma separated list of allowed frontend origins. Default: any.
const CLIENT_ORIGIN = process.env.CLIENT_ORIGIN
  ? process.env.CLIENT_ORIGIN.split(",").map((o) => o.trim())
  : "*";

if (!MONGODB_URI) {
  console.error("Missing MONGODB_URI environment variable.");
  process.exit(1);
}
if (!JWT_SECRET) {
  console.error("Missing JWT_SECRET environment variable.");
  process.exit(1);
}

/* ------------------------------------------------------------------ */
/* Database                                                            */
/* ------------------------------------------------------------------ */
await mongoose.connect(MONGODB_URI);
console.log("Connected to MongoDB.");

const userSchema = new mongoose.Schema(
  {
    username: { type: String, required: true, trim: true },
    usernameLower: { type: String, required: true, unique: true },
    email: { type: String, required: true, unique: true, lowercase: true, trim: true },
    passwordHash: { type: String, required: true },
  },
  { timestamps: true }
);
const User = mongoose.model("User", userSchema);

/* ------------------------------------------------------------------ */
/* Express (auth API)                                                  */
/* ------------------------------------------------------------------ */
const app = express();
app.set("trust proxy", 1); // Railway sits behind a proxy
app.use(cors({ origin: CLIENT_ORIGIN }));
app.use(express.json({ limit: "10kb" }));

// Very small in-memory rate limiter (per IP) for login / signup
function rateLimit(max, windowMs) {
  const hits = new Map();
  setInterval(() => {
    const now = Date.now();
    for (const [ip, rec] of hits) if (rec.reset < now) hits.delete(ip);
  }, windowMs).unref();

  return (req, res, next) => {
    const now = Date.now();
    const rec = hits.get(req.ip);
    if (!rec || rec.reset < now) {
      hits.set(req.ip, { count: 1, reset: now + windowMs });
      return next();
    }
    rec.count += 1;
    if (rec.count > max) {
      return res
        .status(429)
        .json({ error: "Too many attempts. Please try again in a few minutes." });
    }
    next();
  };
}
const authLimiter = rateLimit(20, 15 * 60 * 1000);

const USERNAME_RE = /^[A-Za-z0-9_]{3,20}$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function signToken(user) {
  return jwt.sign({ sub: user.id, username: user.username }, JWT_SECRET, {
    expiresIn: "7d",
  });
}

function publicUser(user) {
  return { username: user.username, email: user.email };
}

// A fake hash so login takes the same time whether or not the user exists
const DUMMY_HASH = bcrypt.hashSync("not-a-real-password", 10);

app.get("/", (_req, res) => {
  res.send("Talkie server is running.");
});

app.post("/api/signup", authLimiter, async (req, res) => {
  try {
    const username = String(req.body?.username ?? "").trim();
    const email = String(req.body?.email ?? "").trim().toLowerCase();
    const password = String(req.body?.password ?? "");

    if (!USERNAME_RE.test(username)) {
      return res.status(400).json({
        error: "Username must be 3-20 characters: letters, numbers or underscore.",
      });
    }
    if (!EMAIL_RE.test(email)) {
      return res.status(400).json({ error: "Please enter a valid email address." });
    }
    if (password.length < 8 || password.length > 72) {
      return res
        .status(400)
        .json({ error: "Password must be between 8 and 72 characters." });
    }

    if (await User.exists({ usernameLower: username.toLowerCase() })) {
      return res.status(409).json({ error: "That username is already taken." });
    }
    if (await User.exists({ email })) {
      return res.status(409).json({ error: "That email is already registered." });
    }

    const passwordHash = await bcrypt.hash(password, 10);
    const user = await User.create({
      username,
      usernameLower: username.toLowerCase(),
      email,
      passwordHash,
    });

    res.status(201).json({ token: signToken(user), user: publicUser(user) });
  } catch (err) {
    if (err?.code === 11000) {
      return res.status(409).json({ error: "That username or email is already in use." });
    }
    console.error("Signup error:", err);
    res.status(500).json({ error: "Something went wrong. Please try again." });
  }
});

app.post("/api/login", authLimiter, async (req, res) => {
  try {
    const identifier = String(req.body?.identifier ?? "").trim().toLowerCase();
    const password = String(req.body?.password ?? "");

    if (!identifier || !password) {
      return res.status(400).json({ error: "Please enter your username and password." });
    }

    const user = await User.findOne({
      $or: [{ usernameLower: identifier }, { email: identifier }],
    });

    const ok = await bcrypt.compare(password, user ? user.passwordHash : DUMMY_HASH);
    if (!user || !ok) {
      return res.status(401).json({ error: "Incorrect username or password." });
    }

    res.json({ token: signToken(user), user: publicUser(user) });
  } catch (err) {
    console.error("Login error:", err);
    res.status(500).json({ error: "Something went wrong. Please try again." });
  }
});

app.get("/api/me", async (req, res) => {
  try {
    const header = req.headers.authorization || "";
    const token = header.startsWith("Bearer ") ? header.slice(7) : null;
    if (!token) return res.status(401).json({ error: "Not logged in." });

    const payload = jwt.verify(token, JWT_SECRET);
    const user = await User.findById(payload.sub);
    if (!user) return res.status(401).json({ error: "Account not found." });

    res.json({ user: publicUser(user) });
  } catch {
    res.status(401).json({ error: "Session expired. Please log in again." });
  }
});

/* ------------------------------------------------------------------ */
/* Socket.io (chat + call signalling)                                  */
/* ------------------------------------------------------------------ */
const server = http.createServer(app);
const io = new Server(server, {
  cors: { origin: CLIENT_ORIGIN, methods: ["GET", "POST"] },
  maxHttpBufferSize: 1e7,
});

// Only logged-in users may connect. The username comes from the token,
// so nobody can pretend to be someone else.
io.use((socket, next) => {
  try {
    const payload = jwt.verify(socket.handshake.auth?.token, JWT_SECRET);
    socket.data.userId = payload.sub;
    socket.data.username = payload.username;
    next();
  } catch {
    next(new Error("Unauthorized"));
  }
});

// Group calls: room -> Map(socketId -> { username, mode, muted, cameraOff })
const calls = new Map();
const MAX_CALL_SIZE = 6; // mesh calls get heavy beyond a handful of people

const validRoom = (room) =>
  typeof room === "string" && room.length > 0 && room.length <= 100;

function callParticipants(room) {
  const members = calls.get(room);
  if (!members) return [];
  return [...members].map(([id, p]) => ({ id, ...p }));
}

function broadcastCall(room) {
  io.to(room).emit("call:participants", {
    room,
    participants: callParticipants(room),
  });
}

function removeFromCall(socket) {
  const room = socket.data.callRoom;
  if (!room) return;
  socket.data.callRoom = null;
  const members = calls.get(room);
  if (!members) return;
  members.delete(socket.id);
  if (members.size === 0) calls.delete(room);
  broadcastCall(room);
}

io.on("connection", (socket) => {
  console.log("A user connected.", socket.id, socket.data.username);

  socket.on("join", (roomId) => {
    if (!validRoom(roomId)) return;
    socket.join(roomId);
    socket.emit("call:participants", { room: roomId, participants: callParticipants(roomId) });
  });

  socket.on("leave", (roomId) => {
    if (!validRoom(roomId)) return;
    if (socket.data.callRoom === roomId) removeFromCall(socket);
    socket.leave(roomId);
  });

  socket.on("send", (packet) => {
    if (!packet || !validRoom(packet.room)) return;
    if (!socket.rooms.has(packet.room)) return; // must have joined the room

    const type = ["text", "image", "video"].includes(packet.type) ? packet.type : "text";
    const message = {
      type,
      room: packet.room,
      username: socket.data.username,
      text: String(packet.text ?? "").slice(0, 4000),
    };

    if (type !== "text") {
      const ok =
        typeof packet.data === "string" && packet.data.startsWith(`data:${type}/`);
      if (!ok) return;
      message.data = packet.data;
    }

    io.to(packet.room).emit("message", message);
  });

  /* ---- Calls ---- */
  socket.on("call:query", ({ room } = {}) => {
    if (!validRoom(room) || !socket.rooms.has(room)) return;
    socket.emit("call:participants", { room, participants: callParticipants(room) });
  });

  socket.on("call:join", (payload, ack) => {
    const reply = typeof ack === "function" ? ack : () => {};
    const room = payload?.room;
    const mode = payload?.mode === "video" ? "video" : "audio";

    if (!validRoom(room) || !socket.rooms.has(room)) {
      return reply({ ok: false, error: "Join the group before starting a call." });
    }

    if (socket.data.callRoom) removeFromCall(socket);

    const members = calls.get(room) ?? new Map();
    if (members.size >= MAX_CALL_SIZE) {
      return reply({ ok: false, error: `This call is full (max ${MAX_CALL_SIZE} people).` });
    }

    const existing = callParticipants(room);
    members.set(socket.id, {
      username: socket.data.username,
      mode,
      muted: false,
      cameraOff: false,
    });
    calls.set(room, members);
    socket.data.callRoom = room;

    // The newcomer sends an offer to everyone already in the call
    reply({ ok: true, peers: existing });
    broadcastCall(room);
  });

  socket.on("call:signal", ({ to, data } = {}) => {
    const room = socket.data.callRoom;
    if (!room || typeof to !== "string" || !data) return;
    const target = io.sockets.sockets.get(to);
    if (!target || target.data.callRoom !== room) return;
    target.emit("call:signal", {
      from: socket.id,
      username: socket.data.username,
      data,
    });
  });

  socket.on("call:state", ({ muted, cameraOff } = {}) => {
    const room = socket.data.callRoom;
    const member = room && calls.get(room)?.get(socket.id);
    if (!member) return;
    member.muted = Boolean(muted);
    member.cameraOff = Boolean(cameraOff);
    broadcastCall(room);
  });

  socket.on("call:leave", () => removeFromCall(socket));

  socket.on("disconnect", () => removeFromCall(socket));
});

server.listen(PORT, () => {
  console.log(`Server is running on Port ${PORT}.`);
});
