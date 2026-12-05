const express = require("express");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const Database = require("better-sqlite3");

const BOT_TOKEN = process.env.BOT_TOKEN;
const PORT = process.env.PORT || 3000;
const DB_PATH = process.env.DB_PATH || "./data/verify.db";

if (!BOT_TOKEN) {
  throw new Error("BOT_TOKEN is missing");
}

fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });

const db = new Database(DB_PATH);

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  tg_id TEXT PRIMARY KEY,
  device_id TEXT NOT NULL,
  status TEXT NOT NULL,
  first_seen INTEGER,
  last_seen INTEGER
);
`);

const app = express();

app.use(express.json());
app.use(express.static(path.join(__dirname, "public")));

function verifyTelegram(data) {
  const params = new URLSearchParams(data);
  const hash = params.get("hash");
  const authDate = Number(params.get("auth_date"));

  if (!hash || !authDate) return null;

  const age = Date.now() / 1000 - authDate;
  if (age < -30 || age > 3600) return null;

  params.delete("hash");
  params.sort();

  const check = [...params.entries()]
    .map(([k, v]) => `${k}=${v}`)
    .join("\n");

  const secret = crypto
    .createHmac("sha256", "WebAppData")
    .update(BOT_TOKEN)
    .digest();

  const calculated = crypto
    .createHmac("sha256", secret)
    .update(check)
    .digest("hex");

  const a = Buffer.from(hash, "hex");
  const b = Buffer.from(calculated, "hex");

  if (a.length !== b.length ||
      !crypto.timingSafeEqual(a, b)) return null;

  try {
    return JSON.parse(params.get("user"));
  } catch {
    return null;
  }
}

app.get("/api/health", (req, res) => {
  res.json({ ok: true });
});

app.post("/api/verify", (req, res) => {
  const user = verifyTelegram(req.body.initData);

  if (!user) {
    return res.status(403).json({
      ok: false,
      error: "Open through Botworld Telegram bot."
    });
  }

  const deviceId = req.body.deviceId;

  if (typeof deviceId !== "string" ||
      !/^[a-f0-9-]{20,80}$/i.test(deviceId)) {
    return res.status(400).json({ ok: false });
  }

  const id = String(user.id);

  const match = db.prepare(`
    SELECT tg_id FROM users
    WHERE device_id = ? AND tg_id != ?
    LIMIT 1
  `).get(deviceId, id);

  const status = match ? "multi_review" : "verified";
  const now = Date.now();

  db.prepare(`
    INSERT INTO users
    (tg_id, device_id, status, first_seen, last_seen)
    VALUES (?, ?, ?, ?, ?)
    ON CONFLICT(tg_id) DO UPDATE SET
    device_id = excluded.device_id,
    status = excluded.status,
    last_seen = excluded.last_seen
  `).run(id, deviceId, status, now, now);

  res.json({ ok: true, status });
});

app.listen(PORT, "0.0.0.0", () => {
  console.log("Botworld verification running");
});
