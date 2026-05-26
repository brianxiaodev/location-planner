import express from "express";
import type { Request, Response, NextFunction } from "express";
import cors from "cors";
import cookieParser from "cookie-parser";
import dotenv from "dotenv";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";
import { Pool } from "pg";
import crypto from "crypto";

dotenv.config();

const app = express();
const PORT = Number(process.env.PORT ?? 3001);
const DATABASE_URL = process.env.DATABASE_URL;
const JWT_SECRET = process.env.JWT_SECRET ?? "dev_jwt_secret";
const CLIENT_URL = process.env.CLIENT_URL ?? "http://localhost:5173";
const GOOGLE_CLIENT_ID = process.env.GOOGLE_CLIENT_ID ?? "";
const GOOGLE_CLIENT_SECRET = process.env.GOOGLE_CLIENT_SECRET ?? "";
const GOOGLE_REDIRECT_URI =
  process.env.GOOGLE_REDIRECT_URI ?? process.env.GOOGLE_CALLBACK_URL ?? `http://localhost:${PORT}/auth/google/callback`;

if (!DATABASE_URL) {
  throw new Error("DATABASE_URL is required");
}

if (!GOOGLE_CLIENT_ID || !GOOGLE_CLIENT_SECRET) {
  console.warn("Google OAuth is not fully configured. Set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET.");
}

const pool = new Pool({ connectionString: DATABASE_URL });

app.use(
  cors({
    origin: CLIENT_URL,
    credentials: true,
  })
);
app.use(express.json());
app.use(cookieParser());

interface User {
  id: string;
  email: string;
  display_name: string;
}

interface AuthenticatedRequest extends Request {
  user?: User;
}

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      email TEXT NOT NULL UNIQUE,
      password_hash TEXT,
      display_name TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    DO $$
    BEGIN
      IF EXISTS (
        SELECT 1
        FROM information_schema.columns
        WHERE table_name = 'users'
          AND column_name = 'password_hash'
          AND is_nullable = 'NO'
      ) THEN
        ALTER TABLE users ALTER COLUMN password_hash DROP NOT NULL;
      END IF;
    END $$;

    CREATE TABLE IF NOT EXISTS events (
      id TEXT PRIMARY KEY,
      title TEXT NOT NULL,
      description TEXT,
      latitude DOUBLE PRECISION NOT NULL,
      longitude DOUBLE PRECISION NOT NULL,
      start_time TIMESTAMPTZ NOT NULL,
      created_by TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS locations (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      latitude DOUBLE PRECISION NOT NULL,
      longitude DOUBLE PRECISION NOT NULL,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE (user_id)
    );
  `);
}

function createToken(user: User) {
  return jwt.sign({ sub: user.id, email: user.email }, JWT_SECRET, {
    expiresIn: "7d",
  });
}

async function authMiddleware(req: AuthenticatedRequest, res: Response, next: NextFunction) {
  const token = req.cookies["location_app_token"];
  if (!token) {
    return res.status(401).json({ error: "Authentication required" });
  }

  try {
    const payload = jwt.verify(token, JWT_SECRET) as { sub: string; email: string };
    const user = await fetchUserById(payload.sub);
    if (!user) {
      return res.status(401).json({ error: "Invalid authentication token" });
    }
    req.user = user;
    next();
  } catch (error) {
    return res.status(401).json({ error: "Invalid authentication token" });
  }
}

async function fetchUserById(id: string) {
  const result = await pool.query("SELECT id, email, display_name FROM users WHERE id = $1", [id]);
  return result.rows[0] as User | undefined;
}

app.get("/", (req, res) => {
  res.send("API running");
});

function buildGoogleAuthUrl() {
  const params = new URLSearchParams({
    client_id: GOOGLE_CLIENT_ID,
    redirect_uri: GOOGLE_REDIRECT_URI,
    response_type: "code",
    scope: "openid email profile",
    access_type: "offline",
    prompt: "select_account",
  });
  return `https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`;
}

async function fetchGoogleTokens(code: string) {
  const body = new URLSearchParams({
    code,
    client_id: GOOGLE_CLIENT_ID,
    client_secret: GOOGLE_CLIENT_SECRET,
    redirect_uri: GOOGLE_REDIRECT_URI,
    grant_type: "authorization_code",
  });

  const response = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: body.toString(),
  });

  if (!response.ok) {
    const payload = await response.text();
    throw new Error(`Google token exchange failed: ${payload}`);
  }

  return response.json() as Promise<{
    access_token: string;
    id_token?: string;
    expires_in?: number;
    refresh_token?: string;
    token_type?: string;
  }>;
}

async function fetchGoogleUserInfo(accessToken: string) {
  const response = await fetch("https://www.googleapis.com/oauth2/v3/userinfo", {
    headers: {
      Authorization: `Bearer ${accessToken}`,
    },
  });

  if (!response.ok) {
    const payload = await response.text();
    throw new Error(`Google userinfo fetch failed: ${payload}`);
  }

  return response.json() as Promise<{
    email: string;
    email_verified: boolean;
    name?: string;
    picture?: string;
  }>;
}

async function createOrGetGoogleUser(email: string, displayName: string) {
  const normalizedEmail = email.toLowerCase();
  const existing = await pool.query(
    "SELECT id, email, display_name FROM users WHERE email = $1",
    [normalizedEmail]
  );
  if (existing.rows[0]) {
    return existing.rows[0] as User;
  }

  const userId = crypto.randomUUID();
  const result = await pool.query(
    `INSERT INTO users (id, email, display_name) VALUES ($1, $2, $3) RETURNING id, email, display_name`,
    [userId, normalizedEmail, displayName]
  );
  return result.rows[0] as User;
}

app.get("/auth/google", (req, res) => {
  if (!GOOGLE_CLIENT_ID || !GOOGLE_CLIENT_SECRET) {
    return res.status(500).json({ error: "Google OAuth is not configured" });
  }
  return res.redirect(buildGoogleAuthUrl());
});

app.get("/auth/google/callback", async (req: Request, res: Response) => {
  const code = req.query.code;
  const error = req.query.error;

  if (error) {
    return res.status(400).send(`Google OAuth error: ${error}`);
  }

  if (!code || typeof code !== "string") {
    return res.status(400).send("Missing authorization code");
  }

  try {
    const tokens = await fetchGoogleTokens(code);
    const userInfo = await fetchGoogleUserInfo(tokens.access_token);

    if (!userInfo.email || !userInfo.email_verified) {
      return res.status(400).send("Google account does not have a verified email");
    }

    const user = await createOrGetGoogleUser(userInfo.email, userInfo.name ?? userInfo.email);
    const token = createToken(user);

    res.cookie("location_app_token", token, {
      httpOnly: true,
      secure: false,
      sameSite: "none",
      maxAge: 7 * 24 * 60 * 60 * 1000,
      path: "/",
    });

    return res.redirect(CLIENT_URL);
  } catch (err) {
    console.error(err);
    return res.status(500).send("Google authentication failed");
  }
});

app.post("/auth/register", async (req: Request, res: Response) => {
  const { email, password, displayName } = req.body;

  if (!email || !password || !displayName) {
    return res.status(400).json({ error: "email, password, and displayName are required" });
  }

  const userId = crypto.randomUUID();
  const passwordHash = await bcrypt.hash(password, 10);

  try {
    const result = await pool.query(
      `INSERT INTO users (id, email, password_hash, display_name) VALUES ($1, $2, $3, $4) RETURNING id, email, display_name`,
      [userId, email.toLowerCase(), passwordHash, displayName]
    );

    const user = result.rows[0] as User;
    const token = createToken(user);

    res.cookie("location_app_token", token, {
      httpOnly: true,
      secure: false,
      sameSite: "none",
      maxAge: 7 * 24 * 60 * 60 * 1000,
      path: "/",
    });

    return res.status(201).json({ user });
  } catch (error) {
    const message = error instanceof Error ? error.message : "Registration failed";
    if (message.includes("duplicate key value")) {
      return res.status(409).json({ error: "Email already in use" });
    }
    return res.status(500).json({ error: "Registration failed" });
  }
});

app.post("/auth/login", async (req: Request, res: Response) => {
  const { email, password } = req.body;

  if (!email || !password) {
    return res.status(400).json({ error: "email and password are required" });
  }

  const result = await pool.query(
    `SELECT id, email, password_hash, display_name FROM users WHERE email = $1`,
    [email.toLowerCase()]
  );
  const userRecord = result.rows[0];

  if (!userRecord || !userRecord.password_hash) {
    return res.status(401).json({ error: "Invalid email or password" });
  }

  const passwordMatches = await bcrypt.compare(password, userRecord.password_hash);
  if (!passwordMatches) {
    return res.status(401).json({ error: "Invalid email or password" });
  }

  const user: User = {
    id: userRecord.id,
    email: userRecord.email,
    display_name: userRecord.display_name,
  };
  const token = createToken(user);

  res.cookie("location_app_token", token, {
    httpOnly: true,
    secure: false,
    sameSite: "none",
    maxAge: 7 * 24 * 60 * 60 * 1000,
    path: "/",
  });

  return res.json({ user });
});

app.post("/auth/logout", (req: Request, res: Response) => {
  res.clearCookie("location_app_token", {
    httpOnly: true,
    secure: false,
    sameSite: "none",
    path: "/",
  });
  return res.json({ success: true });
});

app.get("/auth/me", authMiddleware, async (req: AuthenticatedRequest, res: Response) => {
  const verifiedUser = req.user;
  if (!verifiedUser) {
    return res.status(401).json({ error: "Authentication required" });
  }

  const user = await fetchUserById(verifiedUser.id);
  if (!user) {
    return res.status(404).json({ error: "User not found" });
  }

  return res.json({ user });
});

app.get("/events", async (req: Request, res: Response) => {
  const result = await pool.query(
    `SELECT e.id, e.title, e.description, e.latitude, e.longitude, e.start_time, e.created_at, u.id AS creator_id, u.display_name AS creator_name
     FROM events e
     JOIN users u ON u.id = e.created_by
     ORDER BY e.start_time ASC`
  );
  return res.json({ events: result.rows });
});

app.post("/events", authMiddleware, async (req: AuthenticatedRequest, res: Response) => {
  const { title, description, latitude, longitude, startTime } = req.body;
  const creator = req.user;

  if (!creator) {
    return res.status(401).json({ error: "Authentication required" });
  }

  if (!title || typeof latitude !== "number" || typeof longitude !== "number" || !startTime) {
    return res.status(400).json({ error: "title, latitude, longitude, and startTime are required" });
  }

  const eventId = crypto.randomUUID();
  await pool.query(
    `INSERT INTO events (id, title, description, latitude, longitude, start_time, created_by)
     VALUES ($1, $2, $3, $4, $5, $6, $7)`,
    [eventId, title, description ?? null, latitude, longitude, new Date(startTime), creator.id]
  );

  return res.status(201).json({ eventId });
});

app.get("/locations", async (req: Request, res: Response) => {
  const result = await pool.query(
    `SELECT l.user_id, l.latitude, l.longitude, l.updated_at, u.display_name
     FROM locations l
     JOIN users u ON u.id = l.user_id
     ORDER BY l.updated_at DESC`
  );
  return res.json({ locations: result.rows });
});

app.post("/locations", authMiddleware, async (req: AuthenticatedRequest, res: Response) => {
  const { latitude, longitude } = req.body;
  const user = req.user;

  if (!user) {
    return res.status(401).json({ error: "Authentication required" });
  }

  if (typeof latitude !== "number" || typeof longitude !== "number") {
    return res.status(400).json({ error: "latitude and longitude must be numbers" });
  }

  const locationId = crypto.randomUUID();
  await pool.query(
    `INSERT INTO locations (id, user_id, latitude, longitude) VALUES ($1, $2, $3, $4)
     ON CONFLICT (user_id) DO UPDATE SET latitude = EXCLUDED.latitude, longitude = EXCLUDED.longitude, updated_at = NOW()`,
    [locationId, user.id, latitude, longitude]
  );

  return res.status(200).json({ success: true });
});

app.use((err: Error, req: Request, res: Response, next: NextFunction) => {
  console.error(err);
  res.status(500).json({ error: "Internal server error" });
});

initDb()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`Server running on port ${PORT}`);
    });
  })
  .catch((error) => {
    console.error("Failed to initialize database:", error);
    process.exit(1);
  });

