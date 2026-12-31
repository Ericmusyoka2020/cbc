require("dotenv").config();
const path = require("path");
const crypto = require("crypto");
const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { createClient } = require("@libsql/client");

const db = createClient({
  url: process.env.TURSO_DATABASE_URL,
  authToken: process.env.TURSO_AUTH_TOKEN,
});

const app = express();
const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET;
const allowedOrigins = (process.env.CORS_ORIGINS || "http://localhost:3000").split(",").map((value) => value.trim()).filter(Boolean);

app.use(helmet({ contentSecurityPolicy: false, crossOriginResourcePolicy: { policy: "cross-origin" } }));
app.use(cors({ origin(origin, callback) { if (!origin || origin === "null" || allowedOrigins.includes(origin)) callback(null, true); else callback(new Error("Origin not allowed")); } }));
app.use(express.json({ limit: "1mb" }));
app.use("/api", rateLimit({ windowMs: 60 * 1000, limit: 120, standardHeaders: true, legacyHeaders: false }));
app.get("/pay.html", (_req, res) => res.sendFile(path.join(__dirname, "pay.html")));
app.get("/sms.html", (_req, res) => res.sendFile(path.join(__dirname, "sms.html")));
app.use(express.static(path.join(__dirname, "public"), {
  maxAge: "7d",
  etag: true,
  setHeaders(res, filePath) {
    if (filePath.endsWith(".html")) res.setHeader("Cache-Control", "no-cache");
  }
}));

async function query(sql, args = []) { return db.execute({ sql, args }); }

async function expireInactiveSessions() {
  await query("UPDATE sessions SET active = 0, ended_at = CURRENT_TIMESTAMP, user_agent = COALESCE(user_agent, '') || ' [SIGNED_OUT_INACTIVE_5_MINUTES]' WHERE active = 1 AND datetime(last_activity) <= datetime('now', '-5 minutes')");
}
if (process.env.VERCEL !== "1") setInterval(expireInactiveSessions, 30 * 1000);

async function initializeDatabase() {
  const statements = [
    `CREATE TABLE IF NOT EXISTS teachers (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, phone TEXT NOT NULL UNIQUE, email TEXT, password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'teacher', school_name TEXT, school_location TEXT, school_phone TEXT, status TEXT NOT NULL DEFAULT 'trial', trial_start TEXT NOT NULL, trial_end TEXT NOT NULL, max_sessions INTEGER NOT NULL DEFAULT 1, sms_balance REAL NOT NULL DEFAULT 0, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
    `CREATE TABLE IF NOT EXISTS schools (id INTEGER PRIMARY KEY AUTOINCREMENT, teacher_id INTEGER NOT NULL, name TEXT NOT NULL, location TEXT, phone TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
    `CREATE TABLE IF NOT EXISTS academic_years (id INTEGER PRIMARY KEY AUTOINCREMENT, teacher_id INTEGER NOT NULL, name TEXT NOT NULL, is_active INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
    `CREATE TABLE IF NOT EXISTS terms (id INTEGER PRIMARY KEY AUTOINCREMENT, teacher_id INTEGER NOT NULL, year_id INTEGER NOT NULL, name TEXT NOT NULL, is_active INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
    `CREATE TABLE IF NOT EXISTS classes (id INTEGER PRIMARY KEY AUTOINCREMENT, teacher_id INTEGER NOT NULL, name TEXT NOT NULL, stream TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
    `CREATE TABLE IF NOT EXISTS class_streams (id INTEGER PRIMARY KEY AUTOINCREMENT, teacher_id INTEGER NOT NULL, class_id INTEGER NOT NULL, name TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(class_id, name))`,
    `CREATE TABLE IF NOT EXISTS subjects (id INTEGER PRIMARY KEY AUTOINCREMENT, teacher_id INTEGER NOT NULL, name TEXT NOT NULL, code TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
    `CREATE TABLE IF NOT EXISTS students (id INTEGER PRIMARY KEY AUTOINCREMENT, teacher_id INTEGER NOT NULL, admission_number TEXT, name TEXT NOT NULL, gender TEXT, class_id INTEGER, stream TEXT, guardian_name TEXT, guardian_phone TEXT, status TEXT NOT NULL DEFAULT 'active', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
    `CREATE TABLE IF NOT EXISTS attendance (id INTEGER PRIMARY KEY AUTOINCREMENT, teacher_id INTEGER NOT NULL, class_id INTEGER NOT NULL, student_id INTEGER NOT NULL, attendance_date TEXT NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(class_id, student_id, attendance_date))`,
    `CREATE TABLE IF NOT EXISTS examinations (id INTEGER PRIMARY KEY AUTOINCREMENT, teacher_id INTEGER NOT NULL, title TEXT NOT NULL, term_id INTEGER, class_id INTEGER, weight REAL NOT NULL DEFAULT 100, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
    `CREATE TABLE IF NOT EXISTS comment_bank (id INTEGER PRIMARY KEY AUTOINCREMENT, teacher_id INTEGER NOT NULL, grade TEXT NOT NULL, remark TEXT NOT NULL)`,
    `CREATE TABLE IF NOT EXISTS marks (id INTEGER PRIMARY KEY AUTOINCREMENT, teacher_id INTEGER NOT NULL, examination_id INTEGER NOT NULL, student_id INTEGER NOT NULL, subject_id INTEGER NOT NULL, marks REAL NOT NULL, percentage REAL, cbc_rating TEXT, teacher_comment TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(examination_id, student_id, subject_id))`,
    `CREATE TABLE IF NOT EXISTS sms_failures (id INTEGER PRIMARY KEY AUTOINCREMENT, teacher_id INTEGER NOT NULL, student_id INTEGER, recipient TEXT NOT NULL, reason TEXT NOT NULL, segments INTEGER NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
    `CREATE TABLE IF NOT EXISTS sms_messages (id INTEGER PRIMARY KEY AUTOINCREMENT, teacher_id INTEGER, recipient TEXT NOT NULL, student_id INTEGER, message TEXT NOT NULL, status TEXT NOT NULL, provider_reference TEXT, segments INTEGER, cost REAL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
    `CREATE TABLE IF NOT EXISTS sms_wallets (teacher_id INTEGER PRIMARY KEY, balance REAL NOT NULL DEFAULT 0, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
    `CREATE TABLE IF NOT EXISTS sms_transactions (id INTEGER PRIMARY KEY AUTOINCREMENT, teacher_id INTEGER NOT NULL, type TEXT NOT NULL, amount REAL NOT NULL, balance_after REAL NOT NULL, reference TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
    `CREATE TABLE IF NOT EXISTS sms_pricing (id INTEGER PRIMARY KEY, gsm7_segment_price REAL NOT NULL DEFAULT 1, unicode_segment_price REAL NOT NULL DEFAULT 1)`,
    `CREATE TABLE IF NOT EXISTS sms_counting_rules (id INTEGER PRIMARY KEY, gsm_single INTEGER NOT NULL DEFAULT 160, gsm_concat INTEGER NOT NULL DEFAULT 153, unicode_single INTEGER NOT NULL DEFAULT 70, unicode_concat INTEGER NOT NULL DEFAULT 67, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
    `CREATE TABLE IF NOT EXISTS payments (id INTEGER PRIMARY KEY AUTOINCREMENT, teacher_id INTEGER, amount REAL NOT NULL, phone TEXT, reference TEXT NOT NULL UNIQUE, status TEXT NOT NULL DEFAULT 'pending', purpose TEXT, receipt TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
    `CREATE TABLE IF NOT EXISTS sessions (id INTEGER PRIMARY KEY AUTOINCREMENT, teacher_id INTEGER NOT NULL, token_id TEXT NOT NULL UNIQUE, device_name TEXT, device_id TEXT, ip_address TEXT, user_agent TEXT, active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, last_activity TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, expires_at TEXT NOT NULL, ended_at TEXT)`,
    `CREATE TABLE IF NOT EXISTS audit_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, teacher_id INTEGER, action TEXT NOT NULL, details TEXT, ip_address TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
    `CREATE TABLE IF NOT EXISTS registration_otps (id INTEGER PRIMARY KEY AUTOINCREMENT, phone TEXT NOT NULL, code_hash TEXT NOT NULL, payload TEXT NOT NULL, expires_at TEXT NOT NULL, verified INTEGER NOT NULL DEFAULT 0, attempts INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
    `CREATE TABLE IF NOT EXISTS examination_grading (id INTEGER PRIMARY KEY AUTOINCREMENT, teacher_id INTEGER NOT NULL, examination_id INTEGER NOT NULL, grade TEXT NOT NULL, min_marks REAL NOT NULL, max_marks REAL NOT NULL, points REAL, remark TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(examination_id, grade))`,
    `CREATE TABLE IF NOT EXISTS grading_scales (id INTEGER PRIMARY KEY AUTOINCREMENT, teacher_id INTEGER NOT NULL, term_id INTEGER NOT NULL, name TEXT NOT NULL, min_marks REAL NOT NULL, max_marks REAL NOT NULL, points REAL NOT NULL, grade TEXT NOT NULL, remark TEXT)`,
    `CREATE TABLE IF NOT EXISTS student_subjects (id INTEGER PRIMARY KEY AUTOINCREMENT, teacher_id INTEGER NOT NULL, student_id INTEGER NOT NULL, subject_id INTEGER NOT NULL, included INTEGER NOT NULL DEFAULT 1, UNIQUE(student_id, subject_id))`,
    `CREATE TABLE IF NOT EXISTS student_change_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, teacher_id INTEGER NOT NULL, student_id INTEGER NOT NULL, field_name TEXT NOT NULL, previous_value TEXT, new_value TEXT, changed_by INTEGER, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
    `CREATE TABLE IF NOT EXISTS sms_templates (id INTEGER PRIMARY KEY AUTOINCREMENT, teacher_id INTEGER NOT NULL, name TEXT NOT NULL, message TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
    `CREATE TABLE IF NOT EXISTS platform_settings (id INTEGER PRIMARY KEY, otp_new_accounts INTEGER NOT NULL DEFAULT 1, otp_login_default INTEGER NOT NULL DEFAULT 0, subscription_30_day REAL NOT NULL DEFAULT 200, sms_price REAL NOT NULL DEFAULT 0.5, extra_device_price REAL NOT NULL DEFAULT 30)`,
  ];
  statements.push("CREATE TABLE IF NOT EXISTS recycle_bin (id INTEGER PRIMARY KEY AUTOINCREMENT, teacher_id INTEGER NOT NULL, entity_type TEXT NOT NULL, entity_id INTEGER NOT NULL, label TEXT NOT NULL, payload TEXT, deleted_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, purge_at TEXT NOT NULL, restored_at TEXT)");
  for (const sql of statements) await db.execute(sql);
  for (const sql of [
    "ALTER TABLE teachers ADD COLUMN sms_balance REAL NOT NULL DEFAULT 0",
    "ALTER TABLE sms_messages ADD COLUMN student_id INTEGER",
    "ALTER TABLE teachers ADD COLUMN phone_verified INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE students ADD COLUMN guardian_id TEXT",
    "ALTER TABLE sms_messages ADD COLUMN failure_reason TEXT",
    "ALTER TABLE marks ADD COLUMN percentage REAL",
    "ALTER TABLE marks ADD COLUMN cbc_rating TEXT",
    "ALTER TABLE marks ADD COLUMN teacher_comment TEXT",
    "ALTER TABLE examinations ADD COLUMN weight REAL NOT NULL DEFAULT 100",
    "ALTER TABLE examinations ADD COLUMN max_marks REAL NOT NULL DEFAULT 100",
    "ALTER TABLE teachers ADD COLUMN otp_login_required INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE teachers ADD COLUMN subscription_end TEXT",
    "ALTER TABLE teachers ADD COLUMN trial_days_extra INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE teachers ADD COLUMN device_allowance INTEGER NOT NULL DEFAULT 1",
    "ALTER TABLE sessions ADD COLUMN device_vendor TEXT",
    "ALTER TABLE sessions ADD COLUMN device_model TEXT",
    "ALTER TABLE sessions ADD COLUMN browser_version TEXT",
  ]) {
    try { await db.execute(sql); } catch (error) {
      if (!String(error.message).includes("duplicate column name") && !String(error.message).includes("already exists")) throw error;
    }
  }
  await db.execute("INSERT OR IGNORE INTO sms_pricing (id) VALUES (1)");
  await db.execute("INSERT OR IGNORE INTO sms_counting_rules (id) VALUES (1)");
  await db.execute("INSERT OR IGNORE INTO platform_settings (id) VALUES (1)");
  await db.execute("INSERT OR IGNORE INTO sms_wallets (teacher_id, balance) SELECT id, sms_balance FROM teachers");
}

function signToken(payload) {
  return jwt.sign(payload, JWT_SECRET, { expiresIn: "12h" });
}

async function auth(req, res, next) {
  const header = req.headers.authorization;
  if (!header?.startsWith("Bearer ")) return res.status(401).json({ message: "Authentication required." });
  try {
    const token = header.slice(7);
    const payload = jwt.verify(token, JWT_SECRET);
    if (payload.role === "admin") { req.user = payload; return next(); }
    const session = await query("SELECT id, active, expires_at FROM sessions WHERE token_id = ?", [payload.sid]);
    if (!session.rows.length || Number(session.rows[0].active) !== 1) return res.status(401).json({ message: "Session expired or ended." });
    if (new Date(session.rows[0].expires_at).getTime() <= Date.now()) return res.status(401).json({ message: "Session expired." });
    const inactive = await query("SELECT id FROM sessions WHERE token_id = ? AND active = 1 AND datetime(last_activity) <= datetime('now', '-5 minutes')", [payload.sid]);
    if (inactive.rows.length) {
      await query("UPDATE sessions SET active = 0, ended_at = CURRENT_TIMESTAMP, user_agent = COALESCE(user_agent, '') || ' [SIGNED_OUT_INACTIVE_5_MINUTES]' WHERE token_id = ?", [payload.sid]);
      return res.status(401).json({ code: "SESSION_INACTIVE", message: "Signed out after 5 minutes without activity." });
    }
    await query("UPDATE sessions SET last_activity = CURRENT_TIMESTAMP WHERE token_id = ?", [payload.sid]);
    req.user = payload;
    next();
  } catch {
    res.status(401).json({ message: "Invalid or expired authentication token." });
  }
}

function requireAdmin(req, res, next) {
  if (req.user.role !== "admin") return res.status(403).json({ message: "Administrator access required." });
  next();
}

app.get("/api/health", async (_req, res) => {
  try { await query("SELECT 1 AS ok"); res.json({ ok: true, database: "connected" }); }
  catch (error) { res.status(503).json({ ok: false, message: "Database unavailable", error: error.message }); }
});

app.post("/api/teacher/password/reset/request", async (req, res) => {
  const phone = String(req.body.phone || "").replace(/[^0-9]/g, "");
  if (!phone) return res.status(400).json({ message: "Registered phone number is required." });
  const account = await query("SELECT id, phone FROM teachers WHERE phone = ?", [phone]);
  if (!account.rows.length) return res.status(404).json({ message: "No account is registered with this phone number." });
  const recent = await query("SELECT created_at FROM registration_otps WHERE phone = ? AND payload LIKE '%password_reset%' AND verified = 0 ORDER BY id DESC LIMIT 1", [phone]);
  if (recent.rows.length && Date.now() - new Date(recent.rows[0].created_at).getTime() < 60000) {
    return res.status(429).json({ code: "OTP_COOLDOWN", message: "Please wait one minute before requesting another OTP." });
  }
  const otp = String(Math.floor(100000 + Math.random() * 900000));
  const codeHash = await bcrypt.hash(otp, 8);
  const expiresAt = new Date(Date.now() + 10 * 60 * 1000).toISOString();
  await query("INSERT INTO registration_otps (phone, code_hash, payload, expires_at) VALUES (?, ?, ?, ?)", [phone, codeHash, JSON.stringify({ password_reset: true, teacher_id: account.rows[0].id }), expiresAt]);
  const providerPhone = phone.startsWith("254") ? phone : `254${phone.replace(/^0/, "")}`;
  const providerResponse = await fetch(`${process.env.SMS_API_URL}/api/send-sms`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ phone_number: providerPhone, message: `MARK BOOK password reset code: ${otp}. It expires in 10 minutes.` }) });
  const providerData = await providerResponse.json().catch(() => ({}));
  if (!providerResponse.ok || providerData.success !== true) return res.status(502).json({ code: "OTP_SMS_FAILED", message: "OTP SMS could not be sent. Try again." });
  res.json({ success: true, message: "OTP sent successfully.", phone, expires_at: expiresAt });
});

app.post("/api/teacher/password/reset/verify", async (req, res) => {
  const phone = String(req.body.phone || "").replace(/[^0-9]/g, "");
  const code = String(req.body.code || "");
  if (!/^\d{6}$/.test(code)) return res.status(400).json({ message: "Enter a 6-digit OTP." });
  const recordResult = await query("SELECT * FROM registration_otps WHERE phone = ? AND payload LIKE '%password_reset%' AND verified = 0 ORDER BY id DESC LIMIT 1", [phone]);
  if (!recordResult.rows.length) return res.status(404).json({ message: "No password reset OTP request found." });
  const record = recordResult.rows[0];
  if (new Date(record.expires_at).getTime() <= Date.now()) return res.status(410).json({ message: "OTP expired. Request a new one." });
  if (!(await bcrypt.compare(code, record.code_hash))) return res.status(400).json({ code: "WRONG_OTP", message: "Wrong OTP. Enter the correct 6-digit code." });
  await query("UPDATE registration_otps SET verified = 1 WHERE id = ?", [record.id]);
  const resetToken = crypto.randomUUID();
  await query("INSERT INTO registration_otps (phone, code_hash, payload, expires_at, verified) VALUES (?, ?, ?, ?, 1)", [phone, await bcrypt.hash(resetToken, 8), JSON.stringify({ password_reset_token: resetToken, teacher_id: JSON.parse(record.payload).teacher_id }), new Date(Date.now() + 15 * 60 * 1000).toISOString()]);
  res.json({ success: true, reset_token: resetToken, message: "OTP verified successfully." });
});

app.post("/api/teacher/password/reset/set", async (req, res) => {
  const phone = String(req.body.phone || "").replace(/[^0-9]/g, "");
  const resetToken = String(req.body.reset_token || "");
  const password = String(req.body.password || "");
  const confirmPassword = String(req.body.password_confirm || "");
  if (password.length < 8) return res.status(400).json({ message: "Password must be at least 8 characters." });
  if (password !== confirmPassword) return res.status(400).json({ message: "Passwords do not match." });
  const recordResult = await query("SELECT * FROM registration_otps WHERE phone = ? AND payload LIKE '%password_reset_token%' AND verified = 1 ORDER BY id DESC LIMIT 1", [phone]);
  if (!recordResult.rows.length) return res.status(403).json({ message: "Verify the reset OTP first." });
  const record = recordResult.rows[0];
  if (new Date(record.expires_at).getTime() <= Date.now()) return res.status(410).json({ message: "Password reset session expired. Request another OTP." });
  let payload;
  try { payload = JSON.parse(record.payload); } catch { return res.status(400).json({ message: "Invalid reset session." }); }
  if (payload.password_reset_token !== resetToken) return res.status(403).json({ message: "Invalid reset token." });
  await query("UPDATE teachers SET password_hash = ? WHERE id = ?", [await bcrypt.hash(password, 12), payload.teacher_id]);
  await query("UPDATE registration_otps SET verified = 0 WHERE id = ?", [record.id]);
  res.json({ success: true, message: "Password changed successfully." });
});

app.post("/api/teacher/otp/request", async (req, res) => {
  const settingsCheck = await query("SELECT otp_new_accounts FROM platform_settings WHERE id = 1");
  if (Number(settingsCheck.rows[0]?.otp_new_accounts || 1) !== 1) {
    return res.status(403).json({ code: "OTP_DISABLED", message: "New account verification OTPs are currently disabled by the administrator." });
  }
  const { name, phone, email, password, school_name, school_location, school_phone } = req.body;
  if (!name || !phone || !password || !school_name) return res.status(400).json({ message: "Name, phone, password and school name are required." });
  if (String(password).length < 8) return res.status(400).json({ message: "Password must be at least 8 characters." });
  const normalizedPhone = String(phone).replace(/[^0-9]/g, "");
  const existing = await query("SELECT id FROM teachers WHERE phone = ?", [normalizedPhone]);
  if (existing.rows.length) return res.status(409).json({ message: "An account already exists for this phone number." });
  const otp = String(Math.floor(100000 + Math.random() * 900000));
  const codeHash = await bcrypt.hash(otp, 8);
  const expiresAt = new Date(Date.now() + 10 * 60 * 1000).toISOString();
  const payload = JSON.stringify({ name, phone: normalizedPhone, email: email || null, password, school_name, school_location: school_location || null, school_phone: school_phone || null });
  const result = await query("INSERT INTO registration_otps (phone, code_hash, payload, expires_at) VALUES (?, ?, ?, ?)", [normalizedPhone, codeHash, payload, expiresAt]);
  const phoneForProvider = normalizedPhone.startsWith("254") ? normalizedPhone : `254${normalizedPhone.replace(/^0/, "")}`;
  const providerResponse = await fetch(`${process.env.SMS_API_URL}/api/send-sms`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ phone_number: phoneForProvider, message: `MARK BOOK verification code: ${otp}. It expires in 10 minutes.` }) });
  if (!providerResponse.ok) {
    await query("DELETE FROM registration_otps WHERE id = ?", [Number(result.lastInsertRowid)]);
    return res.status(502).json({ message: "Could not send the verification OTP." });
  }
  res.status(201).json({ success: true, otp_request_id: Number(result.lastInsertRowid), expires_at: expiresAt });
});

app.post("/api/teacher/otp/verify", async (req, res) => {
  const phone = String(req.body.phone || "").replace(/[^0-9]/g, "");
  const code = String(req.body.code || "");
  const otpRequestId = Number(req.body.otp_request_id || 0);
  if (!phone || !/^\d{6}$/.test(code)) return res.status(400).json({ message: "A 6-digit verification code is required." });
  const result = otpRequestId
    ? await query("SELECT * FROM registration_otps WHERE id = ? AND phone = ?", [otpRequestId, phone])
    : await query("SELECT * FROM registration_otps WHERE phone = ? ORDER BY id DESC LIMIT 1", [phone]);
  if (!result.rows.length) return res.status(404).json({ message: "No OTP request found." });
  const record = result.rows[0];
  if (Number(record.verified) === 1) return res.status(400).json({ message: "This OTP has already been used." });
  if (new Date(record.expires_at).getTime() <= Date.now()) return res.status(410).json({ message: "Verification code expired. Request a new one." });
  if (Number(record.attempts) >= 5) return res.status(429).json({ message: "Too many incorrect attempts." });
  if (!(await bcrypt.compare(code, record.code_hash))) {
    await query("UPDATE registration_otps SET attempts = attempts + 1 WHERE id = ?", [record.id]);
    return res.status(400).json({ code: "WRONG_OTP", message: "Wrong OTP. Enter the correct 6-digit code." });
  }
  const pending = JSON.parse(record.payload);
  const existing = await query("SELECT id FROM teachers WHERE phone = ?", [pending.phone]);
  if (existing.rows.length) return res.status(409).json({ message: "An account already exists for this phone number." });
  const now = new Date();
  const trialEnd = new Date(now.getTime() + 14 * 24 * 60 * 60 * 1000);
  const passwordHash = await bcrypt.hash(pending.password, 12);
  const created = await query(
    `INSERT INTO teachers (name, phone, email, password_hash, school_name, school_location, school_phone, status, trial_start, trial_end, phone_verified, max_sessions, device_allowance)
     VALUES (?, ?, ?, ?, ?, ?, ?, 'trial', ?, ?, 1, 1, 1)`,
    [pending.name, pending.phone, pending.email, passwordHash, pending.school_name, pending.school_location, pending.school_phone, now.toISOString(), trialEnd.toISOString()] 
  );
  const teacherId = Number(created.lastInsertRowid);
  await query("INSERT OR IGNORE INTO sms_wallets (teacher_id, balance) VALUES (?, 0)", [teacherId]);
  await query("INSERT INTO schools (teacher_id, name, location, phone) VALUES (?, ?, ?, ?)", [teacherId, pending.school_name, pending.school_location, pending.school_phone]);
  await query("UPDATE registration_otps SET verified = 1 WHERE id = ?", [record.id]);
  await query("INSERT INTO audit_logs (teacher_id, action, details, ip_address) VALUES (?, 'account_verified', 'Phone OTP verified; 14-day trial started', ?)", [teacherId, req.ip]);
  res.status(201).json({ success: true, account_id: teacherId, trial_end: trialEnd.toISOString(), message: "Phone verified and account created." });
});

app.post("/api/teacher/register", async (req, res) => {
  return res.status(410).json({ message: "Use /api/teacher/otp/request and /api/teacher/otp/verify to create an account." });
});

app.get("/api/teacher/login-security/:phone", async (req, res) => {
  const phone = String(req.params.phone).replace(/[^0-9]/g, "");
  const account = await query("SELECT id, phone, phone_verified, otp_login_required FROM teachers WHERE phone = ?", [phone]);
  if (!account.rows.length) return res.status(404).json({ message: "Account not found." });
  const settings = await query("SELECT otp_login_default FROM platform_settings WHERE id = 1");
  const otpRequired = Number(account.rows[0].otp_login_required || settings.rows[0]?.otp_login_default || 0) === 1;
  res.json({ success: true, otp_required: otpRequired, phone_verified: Number(account.rows[0].phone_verified || 0) === 1 });
});

app.post("/api/teacher/login/otp/send", async (req, res) => {
  const phone = String(req.body.phone || "").replace(/[^0-9]/g, "");
  const password = String(req.body.password || "");
  if (!phone || !password) return res.status(400).json({ message: "Phone and password are required." });
  const account = await query("SELECT * FROM teachers WHERE phone = ?", [phone]);
  if (!account.rows.length || !(await bcrypt.compare(password, account.rows[0].password_hash))) return res.status(401).json({ message: "Invalid phone number or password." });
  const settings = await query("SELECT otp_login_default FROM platform_settings WHERE id = 1");
  const teacher = account.rows[0];

  if (Number(teacher.otp_login_required || settings.rows[0]?.otp_login_default || 0) !== 1) return res.status(200).json({ code: "OTP_DISABLED", otp_required: false, message: "OTP login is disabled. Use phone and password directly." });
  const recent = await query("SELECT created_at FROM registration_otps WHERE phone = ? AND payload LIKE '%login%' AND verified = 0 ORDER BY id DESC LIMIT 1", [phone]);
  if (recent.rows.length) {
    const elapsed = Date.now() - new Date(recent.rows[0].created_at).getTime();
    if (elapsed < 60000) return res.status(429).json({ code: "OTP_COOLDOWN", retry_after_seconds: Math.ceil((60000 - elapsed) / 1000), message: "Please wait before requesting another OTP." });
  }
  const otp = String(Math.floor(100000 + Math.random() * 900000));
  const codeHash = await bcrypt.hash(otp, 8);
  const expiresAt = new Date(Date.now() + 10 * 60 * 1000).toISOString();
  await query("INSERT INTO registration_otps (phone, code_hash, payload, expires_at) VALUES (?, ?, ?, ?)", [phone, codeHash, JSON.stringify({ login: true }), expiresAt]);
  const phoneForProvider = phone.startsWith("254") ? phone : `254${phone.replace(/^0/, "")}`;
  const providerResponse = await fetch(`${process.env.SMS_API_URL}/api/send-sms`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ phone_number: phoneForProvider, message: `MARK BOOK login verification code: ${otp}.` }) });
  const providerData = await providerResponse.json().catch(() => ({}));
  if (!providerResponse.ok || providerData.success !== true) {
    await query("INSERT INTO sms_failures (teacher_id, student_id, recipient, reason, segments) VALUES (?, NULL, ?, ?, 1)", [teacher.id, phoneForProvider, providerData.error || providerData.message || `SMS provider HTTP ${providerResponse.status}`]);
    return res.status(502).json({ code: "OTP_SMS_FAILED", message: "OTP could not be sent. Try again later." });
  }
  res.status(200).json({ success: true, code: "OTP_SENT", otp_required: true, phone, retry_after_seconds: 60, expires_at: expiresAt });
});

app.post("/api/teacher/login", async (req, res) => {
  const { phone, password, device_id, device_name, device_vendor, device_model, browser_version } = req.body;
  if (!phone || !password) return res.status(400).json({ message: "Phone and password are required." });
  const normalizedPhone = String(phone).replace(/[^0-9]/g, "");
  const account = await query("SELECT * FROM teachers WHERE phone = ?", [normalizedPhone]);
  if (!account.rows.length || !(await bcrypt.compare(password, account.rows[0].password_hash))) return res.status(401).json({ message: "Invalid phone number or password." });
  const teacher = account.rows[0];

  if (teacher.status === "suspended") return res.status(403).json({ code: "ACCOUNT_SUSPENDED", message: "This account is suspended. Contact administrator." });
  const settings = await query("SELECT * FROM platform_settings WHERE id = 1");
  const loginOtpRequired = Number(teacher.otp_login_required || settings.rows[0]?.otp_login_default || 0) === 1;
  if (loginOtpRequired && req.body.request_otp_only !== true) {
    const otp = String(Math.floor(100000 + Math.random() * 900000));
    const codeHash = await bcrypt.hash(otp, 8);
    const expiresAt = new Date(Date.now() + 10 * 60 * 1000).toISOString();
    await query("INSERT INTO registration_otps (phone, code_hash, payload, expires_at) VALUES (?, ?, ?, ?)", [normalizedPhone, codeHash, JSON.stringify({ login: true }), expiresAt]);
    const phoneForProvider = normalizedPhone.startsWith("254") ? normalizedPhone : `254${normalizedPhone.replace(/^0/, "")}`;
    await fetch(`${process.env.SMS_API_URL}/api/send-sms`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ phone_number: phoneForProvider, message: `MARK BOOK login verification code: ${otp}. Sent to registered phone ${normalizedPhone}.` }) });
    return res.status(202).json({ code: "OTP_REQUIRED", message: "Correct password. Send OTP to your registered phone.", phone: normalizedPhone, otp_required: true });
  }
  await expireInactiveSessions();
  const active = await query("SELECT COUNT(*) AS count FROM sessions WHERE teacher_id = ? AND active = 1", [teacher.id]);
  const allowance = Number(teacher.device_allowance || teacher.max_sessions || 1);
  if (Number(active.rows[0].count) >= allowance) {
    const oldest = await query("SELECT id, token_id FROM sessions WHERE teacher_id = ? AND active = 1 ORDER BY last_activity ASC, id ASC LIMIT 1", [teacher.id]);
    if (oldest.rows.length) await query("UPDATE sessions SET active = 0, ended_at = CURRENT_TIMESTAMP, user_agent = COALESCE(user_agent, '') || ' [FORCED_OUT_EXTRA_DEVICE]' WHERE id = ?", [oldest.rows[0].id]);
  }
  const sid = crypto.randomUUID();
  const expires = new Date(Date.now() + 12 * 60 * 60 * 1000);
  const ua = req.get("user-agent") || "Browser";
  await query(
    "INSERT INTO sessions (teacher_id, token_id, device_name, device_id, ip_address, user_agent, device_vendor, device_model, browser_version, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    [teacher.id, sid, device_name || "Browser", device_id || crypto.randomUUID(), req.ip, ua, device_vendor || null, device_model || null, browser_version || null, expires.toISOString()] 
  );
  const token = signToken({ sub: teacher.id, sid, role: teacher.role, name: teacher.name });
  res.json({ success: true, token, user: { id: teacher.id, name: teacher.name, role: teacher.role, status: teacher.status, trial_end: teacher.trial_end, device_allowance: allowance }, expires_at: expires.toISOString() });
});

app.post("/api/teacher/subscription/calculate", auth, async (req, res) => {
  const days = Number(req.body.days);
  if (!Number.isInteger(days) || days < 1) return res.status(400).json({ message: "Days must be at least 1." });
  const settings = await query("SELECT subscription_30_day FROM platform_settings WHERE id = 1");
  const price30 = Number(settings.rows[0]?.subscription_30_day || 200);
  const amount = Math.round(price30 * days / 30 * 100) / 100;
  res.json({ success: true, days, amount });
});
app.post("/api/teacher/devices/purchase", auth, async (req, res) => {
  const addDevices = Number(req.body.devices || 1);
  if (!Number.isInteger(addDevices) || addDevices < 1) return res.status(400).json({ message: "Device quantity must be at least 1." });
  const settings = await query("SELECT extra_device_price FROM platform_settings WHERE id = 1");
  const price = Number(settings.rows[0]?.extra_device_price || 30);
  const amount = price * addDevices;
  res.json({ success: true, devices: addDevices, amount, purpose: "extra_device_allowance" });
});
app.post("/api/teacher/sms/purchase/calculate", auth, async (req, res) => {
  const smsCount = Number(req.body.sms_count);
  if (!Number.isInteger(smsCount) || smsCount < 1) return res.status(400).json({ message: "SMS quantity must be at least 1." });
  const settings = await query("SELECT sms_price FROM platform_settings WHERE id = 1");
  const unitPrice = Number(settings.rows[0]?.sms_price || 0.5);
  res.json({ success: true, sms_count: smsCount, amount: Math.round(smsCount * unitPrice * 100) / 100 });
});

app.post("/api/teacher/login/otp/verify", async (req, res) => {
  const phone = String(req.body.phone || "").replace(/[^0-9]/g, "");
  const code = String(req.body.code || "");
  if (!/^\d{6}$/.test(code)) return res.status(400).json({ message: "A 6-digit login OTP is required." });
  const recordResult = await query("SELECT * FROM registration_otps WHERE phone = ? AND verified = 0 ORDER BY id DESC LIMIT 1", [phone]);
  if (!recordResult.rows.length) return res.status(404).json({ message: "No login OTP found." });
  const record = recordResult.rows[0];
  if (new Date(record.expires_at).getTime() <= Date.now()) return res.status(410).json({ message: "Login OTP expired." });
  if (!(await bcrypt.compare(code, record.code_hash))) return res.status(400).json({ code: "WRONG_OTP", message: "Wrong OTP. Enter the correct 6-digit code." });
  await query("UPDATE registration_otps SET verified = 1 WHERE id = ?", [record.id]);
  const account = await query("SELECT * FROM teachers WHERE phone = ?", [phone]);
  if (!account.rows.length) return res.status(404).json({ message: "Account not found." });
  const teacher = account.rows[0];
  await expireInactiveSessions();
  const active = await query("SELECT COUNT(*) AS count FROM sessions WHERE teacher_id = ? AND active = 1", [teacher.id]);
  const allowance = Number(teacher.device_allowance || teacher.max_sessions || 1);
  if (Number(active.rows[0].count) >= allowance) {
    const oldest = await query("SELECT id FROM sessions WHERE teacher_id = ? AND active = 1 ORDER BY last_activity ASC, id ASC LIMIT 1", [teacher.id]);
    if (oldest.rows.length) await query("UPDATE sessions SET active = 0, ended_at = CURRENT_TIMESTAMP, user_agent = COALESCE(user_agent, '') || ' [FORCED_OUT_EXTRA_DEVICE]' WHERE id = ?", [oldest.rows[0].id]);
  }
  const sid = crypto.randomUUID();
  const expires = new Date(Date.now() + 12 * 60 * 60 * 1000);
  await query("INSERT INTO sessions (teacher_id, token_id, device_name, device_id, ip_address, user_agent, expires_at) VALUES (?, ?, 'OTP browser', ?, ?, ?, ?)", [teacher.id, sid, req.body.device_id || crypto.randomUUID(), req.ip, req.get("user-agent") || "Browser", expires.toISOString()]);
  const token = signToken({ sub: teacher.id, sid, role: teacher.role, name: teacher.name });
  res.json({ success: true, token, user: { id: teacher.id, name: teacher.name, role: teacher.role, status: teacher.status, device_allowance: allowance }, expires_at: expires.toISOString() });
});

app.post("/api/auth/logout", auth, async (req, res) => {
  await query("UPDATE sessions SET active = 0, ended_at = CURRENT_TIMESTAMP WHERE token_id = ?", [req.user.sid]);
  res.json({ success: true });
});

app.get("/api/teacher/login-security", auth, async (req, res) => {
  const result = await query("SELECT phone, phone_verified, otp_login_required FROM teachers WHERE id = ?", [req.user.sub]);
  if (!result.rows.length) return res.status(404).json({ message: "Teacher account not found." });
  res.json({ success: true, security: result.rows[0] });
});
app.get("/api/teacher/me", auth, async (req, res) => {
  const result = await query("SELECT id, name, phone, email, role, school_name, status, trial_start, trial_end, max_sessions, created_at FROM teachers WHERE id = ?", [req.user.sub]);
  res.json({ success: true, user: result.rows[0] });
});

app.get("/api/teacher/dashboard", auth, async (req, res) => {
  const id = req.user.sub;
  const [students, classes, attendance, sms, payment] = await Promise.all([
    query("SELECT COUNT(*) AS count FROM students WHERE teacher_id = ? AND status = 'active'", [id]),
    query("SELECT COUNT(*) AS count FROM classes WHERE teacher_id = ?", [id]),
    query("SELECT COUNT(*) AS count FROM attendance WHERE teacher_id = ? AND attendance_date = date('now')", [id]),
    query("SELECT COUNT(*) AS count FROM sms_messages WHERE teacher_id = ?", [id]),
    query("SELECT COUNT(*) AS count FROM payments WHERE teacher_id = ? AND status = 'success'", [id]),
  ]);
  const user = await query("SELECT trial_end, status, max_sessions FROM teachers WHERE id = ?", [id]);
  res.json({ success: true, metrics: { students: students.rows[0].count, classes: classes.rows[0].count, attendance_today: attendance.rows[0].count, sms_sent: sms.rows[0].count, successful_payments: payment.rows[0].count }, account: user.rows[0] });
});

app.get("/api/teacher/classes", auth, async (req, res) => {
  const classes = await query("SELECT * FROM classes WHERE teacher_id = ? ORDER BY name", [req.user.sub]);
  const items = [];
  for (const classRow of classes.rows) {
    const streams = await query("SELECT name FROM class_streams WHERE teacher_id = ? AND class_id = ? ORDER BY name", [req.user.sub, classRow.id]);
    items.push({ ...classRow, streams: streams.rows.map((row) => row.name) });
  }
  res.json({ success: true, items });
});
app.get("/api/teacher/classes/:id/streams", auth, async (req, res) => {
  const classRow = await query("SELECT id, name FROM classes WHERE id = ? AND teacher_id = ?", [req.params.id, req.user.sub]);
  if (!classRow.rows.length) return res.status(404).json({ message: "Class not found." });
  const streams = await query("SELECT name FROM class_streams WHERE teacher_id = ? AND class_id = ? ORDER BY name", [req.user.sub, req.params.id]);
  res.json({ success: true, class: classRow.rows[0], streams: streams.rows.map((row) => row.name) });
});
app.post("/api/teacher/classes/:id/streams", auth, async (req, res) => {
  const classId = Number(req.params.id);
  const classRow = await query("SELECT id FROM classes WHERE id = ? AND teacher_id = ?", [classId, req.user.sub]);
  if (!classRow.rows.length) return res.status(404).json({ message: "Class not found." });
  const names = Array.isArray(req.body.streams)
    ? req.body.streams
    : String(req.body.name || "").split(/[,\n;]/).map((value) => value.trim()).filter(Boolean);
  const uniqueNames = [...new Set(names.map((name) => String(name).trim()).filter(Boolean))];
  if (!uniqueNames.length) return res.status(400).json({ message: "Stream name is required." });
  for (const name of uniqueNames) await query("INSERT OR IGNORE INTO class_streams (teacher_id, class_id, name) VALUES (?, ?, ?)", [req.user.sub, classId, name]);
  res.status(201).json({ success: true, streams: uniqueNames });
});
app.put("/api/teacher/classes/:id/streams/:streamName", auth, async (req, res) => {
  const newName = String(req.body.name || "").trim();
  if (!newName) return res.status(400).json({ message: "New stream name is required." });
  await query("UPDATE class_streams SET name = ? WHERE teacher_id = ? AND class_id = ? AND name = ?", [newName, req.user.sub, req.params.id, decodeURIComponent(req.params.streamName)]);
  await query("UPDATE students SET stream = ? WHERE teacher_id = ? AND class_id = ? AND stream = ?", [newName, req.user.sub, req.params.id, decodeURIComponent(req.params.streamName)]);
  res.json({ success: true, name: newName });
});
app.delete("/api/teacher/classes/:id/streams/:streamName", auth, async (req, res) => {
  const streamName = decodeURIComponent(req.params.streamName);
  const streamRow = await query("SELECT * FROM class_streams WHERE teacher_id = ? AND class_id = ? AND name = ?", [req.user.sub, req.params.id, streamName]);
  if (!streamRow.rows.length) return res.status(404).json({ message: "Stream not found." });
  await query("UPDATE students SET stream = NULL WHERE teacher_id = ? AND class_id = ? AND stream = ?", [req.user.sub, req.params.id, streamName]);
  await query("INSERT INTO recycle_bin (teacher_id, entity_type, entity_id, label, payload, purge_at) VALUES (?, 'stream', ?, ?, ?, ?)", [req.user.sub, streamRow.rows[0].id, streamName, JSON.stringify({ id: streamRow.rows[0].id, class_id: Number(req.params.id), name: streamName }), new Date(Date.now() + 30 * 86400000).toISOString()]);
  await query("DELETE FROM class_streams WHERE teacher_id = ? AND class_id = ? AND name = ?", [req.user.sub, req.params.id, streamName]);
  res.json({ success: true });
});

app.post("/api/teacher/classes/:id/delete", auth, async (req, res) => {
  const classRow = await query("SELECT * FROM classes WHERE id = ? AND teacher_id = ?", [req.params.id, req.user.sub]);
  if (!classRow.rows.length) return res.status(404).json({ message: "Class not found." });
  await query("INSERT INTO recycle_bin (teacher_id, entity_type, entity_id, label, payload, purge_at) VALUES (?, 'class', ?, ?, ?, ?)", [req.user.sub, req.params.id, classRow.rows[0].name, JSON.stringify(classRow.rows[0]), new Date(Date.now() + 30 * 86400000).toISOString()]);
  await query("DELETE FROM classes WHERE id = ? AND teacher_id = ?", [req.params.id, req.user.sub]);
  res.json({ success: true });
});
app.post("/api/teacher/examinations/:id/delete", auth, async (req, res) => {
  const exam = await query("SELECT * FROM examinations WHERE id = ? AND teacher_id = ?", [req.params.id, req.user.sub]);
  if (!exam.rows.length) return res.status(404).json({ message: "Examination not found." });
  await query("INSERT INTO recycle_bin (teacher_id, entity_type, entity_id, label, payload, purge_at) VALUES (?, 'exam', ?, ?, ?, ?)", [req.user.sub, req.params.id, exam.rows[0].title, JSON.stringify(exam.rows[0]), new Date(Date.now() + 30 * 86400000).toISOString()]);
  await query("DELETE FROM examinations WHERE id = ? AND teacher_id = ?", [req.params.id, req.user.sub]);
  res.json({ success: true });
});

app.post("/api/teacher/classes", auth, async (req, res) => {
  if (!req.body.name) return res.status(400).json({ message: "Class name is required." });
  const streams = Array.isArray(req.body.streams)
    ? req.body.streams
    : String(req.body.stream || "").split(/[,\n;]/).map((value) => value.trim()).filter(Boolean);
  const uniqueStreams = [...new Set(streams)];
  const result = await query("INSERT INTO classes (teacher_id, name, stream) VALUES (?, ?, ?)", [req.user.sub, req.body.name, uniqueStreams[0] || null]);
  const classId = Number(result.lastInsertRowid);
  for (const stream of uniqueStreams) await query("INSERT OR IGNORE INTO class_streams (teacher_id, class_id, name) VALUES (?, ?, ?)", [req.user.sub, classId, stream]);
  res.status(201).json({ success: true, id: classId, streams: uniqueStreams });
});

app.get("/api/teacher/students", auth, async (req, res) => {
  const search = req.query.search ? `%${req.query.search}%` : null;
  const result = search
    ? await query("SELECT * FROM students WHERE teacher_id = ? AND (name LIKE ? OR admission_number LIKE ? OR guardian_phone LIKE ?) ORDER BY name", [req.user.sub, search, search, search])
    : await query("SELECT * FROM students WHERE teacher_id = ? ORDER BY name", [req.user.sub]);
  res.json({ success: true, items: result.rows });
});
app.post("/api/teacher/students", auth, async (req, res) => {
  const { name, admission_number, gender, class_id, stream, guardian_name, guardian_phone, guardian_id } = req.body;
  if (!name) return res.status(400).json({ message: "Student name is required." });
  if (class_id && stream) {
    const validStream = await query("SELECT id FROM class_streams WHERE teacher_id = ? AND class_id = ? AND name = ?", [req.user.sub, class_id, stream]);
    if (!validStream.rows.length) return res.status(400).json({ message: "Select a valid stream belonging to this class." });
  }
  const duplicate = admission_number ? await query("SELECT id FROM students WHERE teacher_id = ? AND admission_number = ?", [req.user.sub, admission_number]) : { rows: [] };
  if (duplicate.rows.length) return res.status(409).json({ message: "Admission/index number already exists." });
  const result = await query("INSERT INTO students (teacher_id, admission_number, name, gender, class_id, stream, guardian_name, guardian_phone, guardian_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", [req.user.sub, admission_number || null, name, gender || null, class_id || null, stream || null, guardian_name || null, guardian_phone || null, guardian_id || null]);
  const studentId = Number(result.lastInsertRowid);
  res.status(201).json({ success: true, id: studentId });
});

app.put("/api/teacher/students/:id", auth, async (req, res) => {
  const studentId = Number(req.params.id);
  const current = await query("SELECT * FROM students WHERE id = ? AND teacher_id = ?", [studentId, req.user.sub]);
  if (!current.rows.length) return res.status(404).json({ message: "Student not found." });
  const before = current.rows[0];
  const fields = { name: "name", admission_number: "admission_number", gender: "gender", class_id: "class_id", stream: "stream", guardian_name: "guardian_name", guardian_phone: "guardian_phone", guardian_id: "guardian_id" };
  if (req.body.class_id && req.body.stream) {
    const validStream = await query("SELECT id FROM class_streams WHERE teacher_id = ? AND class_id = ? AND name = ?", [req.user.sub, req.body.class_id, req.body.stream]);
    if (!validStream.rows.length) return res.status(400).json({ message: "Select a valid stream belonging to this class." });
  }
  if (req.body.admission_number) {
    const duplicate = await query("SELECT id FROM students WHERE teacher_id = ? AND admission_number = ? AND id != ?", [req.user.sub, req.body.admission_number, studentId]);
    if (duplicate.rows.length) return res.status(409).json({ message: "Admission/index number already exists." });
  }
  for (const [bodyKey, column] of Object.entries(fields)) {
    if (!Object.prototype.hasOwnProperty.call(req.body, bodyKey)) continue;
    const previous = before[column] === null ? "" : String(before[column]);
    const next = req.body[bodyKey] === null ? "" : String(req.body[bodyKey]);
    if (previous !== next) {
      await query(`UPDATE students SET ${column} = ? WHERE id = ? AND teacher_id = ?`, [req.body[bodyKey] || null, studentId, req.user.sub]);
      await query("INSERT INTO student_change_logs (teacher_id, student_id, field_name, previous_value, new_value, changed_by) VALUES (?, ?, ?, ?, ?, ?)", [req.user.sub, studentId, column, previous, next, req.user.sub]);
    }
  }
  res.json({ success: true, id: studentId });
});

app.get("/api/teacher/attendance", auth, async (req, res) => {
  const date = String(req.query.date || "");
  const classId = req.query.class_id ? Number(req.query.class_id) : null;
  let sql = "SELECT a.*, s.name AS student_name, s.admission_number, s.stream, c.name AS class_name FROM attendance a JOIN students s ON s.id = a.student_id JOIN classes c ON c.id = a.class_id WHERE a.teacher_id = ?";
  const args = [req.user.sub];
  if (date) { sql += " AND a.attendance_date = ?"; args.push(date); }
  if (classId) { sql += " AND a.class_id = ?"; args.push(classId); }
  sql += " ORDER BY a.attendance_date DESC, s.name";
  const result = await query(sql, args);
  res.json({ success: true, items: result.rows });
});

app.post("/api/teacher/students/:id/delete", auth, async (req, res) => {
  const studentId = Number(req.params.id);
  const student = await query("SELECT * FROM students WHERE id = ? AND teacher_id = ?", [studentId, req.user.sub]);
  if (!student.rows.length) return res.status(404).json({ message: "Student not found." });
  await query("UPDATE students SET status = 'deleted' WHERE id = ? AND teacher_id = ?", [studentId, req.user.sub]);
  await query("INSERT INTO recycle_bin (teacher_id, entity_type, entity_id, label, payload, purge_at) VALUES (?, 'student', ?, ?, ?, ?)", [req.user.sub, studentId, student.rows[0].name, JSON.stringify(student.rows[0]), new Date(Date.now() + 30 * 86400000).toISOString()]);
  res.json({ success: true });
});
app.post("/api/teacher/recycle/:id/restore", auth, async (req, res) => {
  const item = await query("SELECT * FROM recycle_bin WHERE id = ? AND teacher_id = ? AND restored_at IS NULL", [req.params.id, req.user.sub]);
  if (!item.rows.length) return res.status(404).json({ message: "Recycle item not found." });
  const record = item.rows[0];
  if (record.entity_type === "student") {
    await query("UPDATE students SET status = 'active' WHERE id = ? AND teacher_id = ?", [record.entity_id, req.user.sub]);
  } else if (record.entity_type === "class") {
    const payload = JSON.parse(record.payload || "{}");
    await query("INSERT OR IGNORE INTO classes (id, teacher_id, name, stream) VALUES (?, ?, ?, ?)", [record.entity_id, req.user.sub, payload.name || record.label, payload.stream || null]);
  } else if (record.entity_type === "exam") {
    const payload = JSON.parse(record.payload || "{}");
    await query("INSERT OR IGNORE INTO examinations (id, teacher_id, title, term_id, class_id) VALUES (?, ?, ?, ?, ?)", [record.entity_id, req.user.sub, payload.title || record.label, payload.term_id || null, payload.class_id || null]);
  } else if (record.entity_type === "stream") {
    const payload = JSON.parse(record.payload || "{}");
    await query("INSERT OR IGNORE INTO class_streams (id, teacher_id, class_id, name) VALUES (?, ?, ?, ?)", [record.entity_id, req.user.sub, payload.class_id, payload.name || record.label]);
  }
  await query("UPDATE recycle_bin SET restored_at = CURRENT_TIMESTAMP WHERE id = ?", [record.id]);
  res.json({ success: true });
});
app.get("/api/teacher/recycle", auth, async (req, res) => {
  const now = new Date().toISOString();
  const expired = await query("SELECT * FROM recycle_bin WHERE teacher_id = ? AND restored_at IS NULL AND purge_at <= ?", [req.user.sub, now]);
  for (const record of expired.rows) {
    if (record.entity_type === "student") await query("DELETE FROM students WHERE id = ? AND teacher_id = ?", [record.entity_id, req.user.sub]);
    if (record.entity_type === "class") await query("DELETE FROM classes WHERE id = ? AND teacher_id = ?", [record.entity_id, req.user.sub]);
    if (record.entity_type === "exam") await query("DELETE FROM examinations WHERE id = ? AND teacher_id = ?", [record.entity_id, req.user.sub]);
    if (record.entity_type === "stream") await query("DELETE FROM class_streams WHERE id = ? AND teacher_id = ?", [record.entity_id, req.user.sub]);
  }
  await query("DELETE FROM recycle_bin WHERE teacher_id = ? AND purge_at <= ?", [req.user.sub, now]);
  setTimeout(purgeExpiredRecycle, 24 * 60 * 60 * 1000);
  const result = await query("SELECT * FROM recycle_bin WHERE teacher_id = ? AND restored_at IS NULL ORDER BY deleted_at DESC", [req.user.sub]);
  res.json({ success: true, items: result.rows });
});

app.post("/api/teacher/attendance", auth, async (req, res) => {
  const { class_id, attendance_date, records } = req.body;
  if (!class_id || !attendance_date || !Array.isArray(records)) return res.status(400).json({ message: "Class, date and attendance records are required." });
  let saved = 0;
  for (const record of records) {
    if (!record.student_id || !["present", "absent"].includes(record.status)) continue;
    await query("INSERT INTO attendance (teacher_id, class_id, student_id, attendance_date, status) VALUES (?, ?, ?, ?, ?) ON CONFLICT(class_id, student_id, attendance_date) DO UPDATE SET status = excluded.status", [req.user.sub, class_id, record.student_id, attendance_date, record.status]);
    saved += 1;
  }
  res.json({ success: true, saved });
});

async function smsSegments(message) {
  const text = String(message);
  const gsmBasic = "@£$¥èéùìòÇ\\nØø\\rÅåΔ_ΦΓΛΩΠΨΣΘΞ ÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?¡ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz\\n";
  const gsmExtended = "^{}\\\\[~]|€";
  let units = 0;
  let gsm7 = true;
  for (const char of text) {
    if (gsmBasic.includes(char)) units += 1;
    else if (gsmExtended.includes(char)) units += 2;
    else { gsm7 = false; break; }
  }
  const rulesResult = await query("SELECT * FROM sms_counting_rules WHERE id = 1");
  const rules = rulesResult.rows[0] || { gsm_single: 160, gsm_concat: 153, unicode_single: 70, unicode_concat: 67 };
  if (!gsm7) {
    const length = [...text].length;
    const segments = length <= Number(rules.unicode_single) ? 1 : Math.ceil(length / Number(rules.unicode_concat));
    return { gsm7: false, character_units: length, segments, thresholds: rules };
  }
  const segments = units <= Number(rules.gsm_single) ? 1 : Math.ceil(units / Number(rules.gsm_concat));
  return { gsm7: true, character_units: units, segments, thresholds: rules };
}

async function sendSmsForStudent(req, res, studentId, message) {
  const studentResult = await query("SELECT * FROM students WHERE id = ? AND teacher_id = ?", [studentId, req.user.sub]);
  if (!studentResult.rows.length) return res.status(404).json({ success: false, error: "Registered student not found." });
  const student = studentResult.rows[0];
  if (!student.guardian_phone) return res.status(400).json({ success: false, error: "This student has no guardian phone number." });
  const phoneNumber = String(student.guardian_phone).replace(/[^0-9]/g, "");
  const phone = phoneNumber.startsWith("254") ? phoneNumber : `254${phoneNumber.replace(/^0/, "")}`;
  const smsData = await smsSegments(message);
  const wallet = await query("SELECT balance FROM sms_wallets WHERE teacher_id = ?", [req.user.sub]);
  const balance = Number(wallet.rows[0]?.balance || 0);
  const cost = smsData.segments;
  if (balance < cost) return res.status(402).json({ success: false, error: "Insufficient SMS balance.", balance, required: cost });

  const providerResponse = await fetch(`${process.env.SMS_API_URL}/api/send-sms`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ phone_number: phone, message }) });
  const data = await providerResponse.json().catch(() => ({}));
  if (!providerResponse.ok || data.success !== true) {
    await query("INSERT INTO sms_messages (teacher_id, student_id, recipient, message, status, provider_reference, segments, cost) VALUES (?, ?, ?, ?, 'failed', ?, ?, ?)", [req.user.sub, student.id, phone, message, data.reference || data.error || null, smsData.segments, cost]);
    return res.status(providerResponse.status || 502).json({ success: false, error: data.error || data.message || "SMS provider rejected the request." });
  }

  const newBalance = balance - cost;
  await query("UPDATE sms_wallets SET balance = ?, updated_at = CURRENT_TIMESTAMP WHERE teacher_id = ?", [newBalance, req.user.sub]);
  await query("UPDATE teachers SET sms_balance = ? WHERE id = ?", [newBalance, req.user.sub]);
  await query("INSERT INTO sms_transactions (teacher_id, type, amount, balance_after, reference) VALUES (?, 'send', ?, ?, ?)", [req.user.sub, -cost, newBalance, data.reference || null]);
  await query("INSERT INTO sms_messages (teacher_id, student_id, recipient, message, status, provider_reference, segments, cost) VALUES (?, ?, ?, ?, 'sent', ?, ?, ?)", [req.user.sub, student.id, phone, message, data.reference || null, smsData.segments, cost]);
  return res.json({ success: true, reference: data.reference || null, student: student.name, balance: newBalance, segments: smsData.segments });
}

app.get("/api/teacher/sms/wallet", auth, async (req, res) => {
  const wallet = await query("SELECT balance FROM sms_wallets WHERE teacher_id = ?", [req.user.sub]);
  res.json({ success: true, balance: Number(wallet.rows[0]?.balance || 0) });
});
app.post("/api/send-sms", auth, async (req, res) => {
  const message = String(req.body.message || "").trim();
  if (!message) return res.status(400).json({ success: false, error: "Message is required." });
  if (!req.body.student_id) return res.status(400).json({ success: false, error: "Select a registered student." });
  return sendSmsForStudent(req, res, Number(req.body.student_id), message);
});
app.get("/api/teacher/sms/failures", auth, async (req, res) => {
  const failures = await query("SELECT sf.*, s.name AS student_name FROM sms_failures sf LEFT JOIN students s ON s.id = sf.student_id WHERE sf.teacher_id = ? ORDER BY sf.created_at DESC LIMIT 500", [req.user.sub]);
  res.json({ success: true, items: failures.rows });
});
app.post("/api/teacher/sms/preview", auth, async (req, res) => {
  const message = String(req.body.message || "").trim();
  if (!message) return res.status(400).json({ success: false, error: "Message is required." });
  const smsData = await smsSegments(message);
  const recipientIds = Array.isArray(req.body.student_ids) ? [...new Set(req.body.student_ids.map(Number).filter(Boolean))] : [];
  const recipientCount = recipientIds.length;
  const wallet = await query("SELECT balance FROM sms_wallets WHERE teacher_id = ?", [req.user.sub]);
  const balance = Number(wallet.rows[0]?.balance || 0);
  const required = smsData.segments * recipientCount;
  res.json({ success: true, ...smsData, recipients: recipientCount, required, balance, sufficient: balance >= required });
});

app.post("/api/send-sms/bulk", auth, async (req, res) => {
  const message = String(req.body.message || "").trim();
  let studentIds = Array.isArray(req.body.student_ids) ? [...new Set(req.body.student_ids.map(Number).filter(Boolean))] : [];
  if (req.body.all_students === true) {
    const all = await query("SELECT id FROM students WHERE teacher_id = ? AND status = 'active' AND guardian_phone IS NOT NULL AND guardian_phone != ''", [req.user.sub]);
    studentIds = all.rows.map((row) => Number(row.id));
  } else if (req.body.class_id || req.body.stream) {
    let sql = "SELECT id FROM students WHERE teacher_id = ? AND status = 'active' AND guardian_phone IS NOT NULL AND guardian_phone != ''";
    const args = [req.user.sub];
    if (req.body.class_id) { sql += " AND class_id = ?"; args.push(req.body.class_id); }
    if (req.body.stream) { sql += " AND stream = ?"; args.push(req.body.stream); }
    const filtered = await query(sql, args);
    studentIds = filtered.rows.map((row) => Number(row.id));
  }
  if (!message || !studentIds.length) return res.status(400).json({ success: false, error: "Message and at least one registered student are required." });
  const smsData = await smsSegments(message);
  const wallet = await query("SELECT balance FROM sms_wallets WHERE teacher_id = ?", [req.user.sub]);
  const balance = Number(wallet.rows[0]?.balance || 0);
  const required = smsData.segments * studentIds.length;
  if (balance < required) return res.status(402).json({ success: false, error: "Insufficient SMS balance.", balance, required });

  const results = [];
  const failures = [];
  for (const studentId of studentIds) {
    const studentResult = await query("SELECT * FROM students WHERE id = ? AND teacher_id = ?", [studentId, req.user.sub]);
    if (!studentResult.rows.length || !studentResult.rows[0].guardian_phone) {
      const reason = !studentResult.rows.length ? "Student no longer exists" : "Invalid or missing guardian phone number";
      failures.push({ student_id: studentId, recipient: "", reason });
      continue;
    }
    const student = studentResult.rows[0];
    const rawPhone = String(student.guardian_phone).replace(/[^0-9]/g, "");
    const phone = rawPhone.startsWith("254") ? rawPhone : `254${rawPhone.replace(/^0/, "")}`;
    const providerResponse = await fetch(`${process.env.SMS_API_URL}/api/send-sms`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ phone_number: phone, message }) });
    const data = await providerResponse.json().catch(() => ({}));
    const sent = providerResponse.ok && data.success === true;
    await query("INSERT INTO sms_messages (teacher_id, student_id, recipient, message, status, provider_reference, segments, cost) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", [req.user.sub, student.id, phone, message, sent ? "sent" : "failed", data.reference || data.error || null, smsData.segments, sent ? smsData.segments : 0]);
    if (sent) results.push({ student_id: student.id, name: student.name, reference: data.reference || null });
    else {
      const reason = data.error || data.message || `SMS provider rejected the request (HTTP ${providerResponse.status})`;
      failures.push({ student_id: student.id, name: student.name, recipient: phone, reason });
      await query("INSERT INTO sms_failures (teacher_id, student_id, recipient, reason, segments) VALUES (?, ?, ?, ?, ?)", [req.user.sub, student.id, phone, reason, smsData.segments]);
    }
  }
  const spent = results.length * smsData.segments;
  const newBalance = balance - spent;
  await query("UPDATE sms_wallets SET balance = ?, updated_at = CURRENT_TIMESTAMP WHERE teacher_id = ?", [newBalance, req.user.sub]);
  await query("UPDATE teachers SET sms_balance = ? WHERE id = ?", [newBalance, req.user.sub]);
  if (spent) await query("INSERT INTO sms_transactions (teacher_id, type, amount, balance_after, reference) VALUES (?, 'bulk_send', ?, ?, 'bulk')", [req.user.sub, -spent, newBalance]);
  res.json({ success: true, sent: results.length, failed: failures.length, balance: newBalance, segments: smsData.segments, results, failures });
});

app.get("/api/teacher/subscription", auth, async (req, res) => {
  const result = await query("SELECT trial_start, trial_end, subscription_end, status, device_allowance FROM teachers WHERE id = ?", [req.user.sub]);
  const teacher = result.rows[0];
  const now = Date.now();
  const trialEnd = teacher?.trial_end ? new Date(teacher.trial_end).getTime() : 0;
  const subscriptionEnd = teacher?.subscription_end ? new Date(teacher.subscription_end).getTime() : 0;
  const trialActive = trialEnd > now && teacher.status !== "suspended";
  const subscriptionActive = subscriptionEnd > now && teacher.status !== "suspended";
  res.json({ success: true, state: teacher.status === "suspended" ? "suspended" : subscriptionActive ? "paid" : trialActive ? "free_trial" : "expired", trial: { start: teacher.trial_start, end: teacher.trial_end, active: trialActive, remaining_days: trialActive ? Math.ceil((trialEnd - now) / 86400000) : 0 }, subscription: { end: teacher.subscription_end, active: subscriptionActive }, devices: { allowance: Number(teacher.device_allowance || 1) } });
});
app.get("/api/teacher/payments", auth, async (req, res) => {
  const result = await query("SELECT id, amount, phone, reference, status, purpose, receipt, created_at, updated_at FROM payments WHERE teacher_id = ? ORDER BY created_at DESC", [req.user.sub]);
  res.json({ success: true, items: result.rows });
});

app.post("/api/stk-push", auth, async (req, res) => {
  const days = Number(req.body.days);
  const settings = await query("SELECT subscription_30_day FROM platform_settings WHERE id = 1");
  const monthlyPrice = Number(settings.rows[0]?.subscription_30_day || 200);
  if (!Number.isInteger(days) || days < 1) return res.status(400).json({ success: false, message: "Select valid subscription days." });
  const amount = Math.round(monthlyPrice * days / 30 * 100) / 100;
  const phoneNumber = String(req.body.phone_number || "").replace(/[^0-9]/g, "");
  if (!Number.isFinite(amount) || amount <= 0 || !phoneNumber) return res.status(400).json({ success: false, message: "Valid amount and phone number are required." });
  const providerUrl = `${process.env.PAYMENT_API_URL}/api/stk-push`;
  const providerResponse = await fetch(providerUrl, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ amount, phone_number: phoneNumber }) });
  const data = await providerResponse.json().catch(() => ({}));
  if (!providerResponse.ok || data.success !== true) return res.status(providerResponse.status).json({ success: false, message: data.message || data.error || "Could not initiate payment." });
  const reference = data.transaction_id || data.external_reference || crypto.randomUUID();
  await query("INSERT OR IGNORE INTO payments (teacher_id, amount, phone, reference, status, purpose) VALUES (?, ?, ?, ?, 'pending', 'subscription')", [req.user.sub, amount, phoneNumber, reference]);
  res.json({ success: true, transaction_id: reference, external_reference: reference });
});

app.get("/api/status", auth, async (req, res) => {
  const providerResponse = await fetch(`${process.env.PAYMENT_API_URL}/api/status`);
  const data = await providerResponse.json().catch(() => ({}));
  if (!providerResponse.ok) return res.status(providerResponse.status).json({ status: false, message: data.message || "Could not check payment status." });
  const callback = data.response;
  const code = Number(callback?.ResultCode ?? callback?.result_code);
  if (code === 0) {
    await query("UPDATE payments SET status = 'success', receipt = ?, updated_at = CURRENT_TIMESTAMP WHERE teacher_id = ? AND status = 'pending'", [callback.MpesaReceiptNumber || callback.mpesa_receipt || null, req.user.sub]);
  } else if (Number.isInteger(code)) {
    await query("UPDATE payments SET status = 'failed', updated_at = CURRENT_TIMESTAMP WHERE teacher_id = ? AND status = 'pending'", [req.user.sub]);
  }
  res.json(data);
});

app.get("/api/teacher/academic-years", auth, async (req, res) => res.json({ success: true, items: (await query("SELECT * FROM academic_years WHERE teacher_id = ? ORDER BY created_at DESC", [req.user.sub])).rows }));
app.post("/api/teacher/academic-years", auth, async (req, res) => {
  const name = String(req.body.name || "").trim();
  if (!name) return res.status(400).json({ message: "Academic year name is required." });
  await query("UPDATE academic_years SET is_active = 0 WHERE teacher_id = ?", [req.user.sub]);
  const created = await query("INSERT INTO academic_years (teacher_id, name, is_active) VALUES (?, ?, 1)", [req.user.sub, name]);
  const yearId = Number(created.lastInsertRowid);
  for (const termName of ["Term 1", "Term 2", "Term 3"]) await query("INSERT INTO terms (teacher_id, year_id, name, is_active) VALUES (?, ?, ?, ?)", [req.user.sub, yearId, termName, termName === "Term 1" ? 1 : 0]);
  res.status(201).json({ success: true, id: yearId, terms: ["Term 1", "Term 2", "Term 3"] });
});

app.get("/api/teacher/terms", auth, async (req, res) => {
  const result = await query("SELECT t.*, y.name AS year_name FROM terms t JOIN academic_years y ON y.id = t.year_id WHERE t.teacher_id = ? ORDER BY t.year_id DESC, t.id", [req.user.sub]);
  res.json({ success: true, items: result.rows });
});
app.post("/api/teacher/terms/:id/activate", auth, async (req, res) => {
  const term = await query("SELECT year_id FROM terms WHERE id = ? AND teacher_id = ?", [req.params.id, req.user.sub]);
  if (!term.rows.length) return res.status(404).json({ message: "Term not found." });
  await query("UPDATE terms SET is_active = 0 WHERE teacher_id = ?", [req.user.sub]);
  await query("UPDATE terms SET is_active = 1 WHERE id = ? AND teacher_id = ?", [req.params.id, req.user.sub]);
  await query("UPDATE academic_years SET is_active = 0 WHERE teacher_id = ?", [req.user.sub]);
  await query("UPDATE academic_years SET is_active = 1 WHERE id = ? AND teacher_id = ?", [term.rows[0].year_id, req.user.sub]);
  res.json({ success: true });
});

app.get("/api/teacher/subjects", auth, async (req, res) => res.json({ success: true, items: (await query("SELECT * FROM subjects WHERE teacher_id = ? ORDER BY name", [req.user.sub])).rows }));
app.post("/api/teacher/subjects", auth, async (req, res) => {
  const name = String(req.body.name || "").trim();
  const code = String(req.body.code || "").trim().toUpperCase();
  if (!name) return res.status(400).json({ message: "Subject name is required." });
  if (!code) return res.status(400).json({ message: "Subject code is required." });
  const duplicateName = await query("SELECT id FROM subjects WHERE teacher_id = ? AND lower(name) = lower(?)", [req.user.sub, name]);
  if (duplicateName.rows.length) return res.status(409).json({ message: "A subject with this name already exists." });
  const duplicateCode = await query("SELECT id FROM subjects WHERE teacher_id = ? AND upper(code) = ?", [req.user.sub, code]);
  if (duplicateCode.rows.length) return res.status(409).json({ message: `Subject code ${code} already belongs to another subject.` });
  const created = await query("INSERT INTO subjects (teacher_id, name, code) VALUES (?, ?, ?)", [req.user.sub, name, code]);
  res.status(201).json({ success: true, id: Number(created.lastInsertRowid), name, code });
});
app.delete("/api/teacher/subjects/:id", auth, async (req, res) => {
  await query("DELETE FROM student_subjects WHERE teacher_id = ? AND subject_id = ?", [req.user.sub, req.params.id]);
  await query("DELETE FROM subjects WHERE id = ? AND teacher_id = ?", [req.params.id, req.user.sub]);
  res.json({ success: true });
});
app.put("/api/teacher/students/:studentId/subjects/:subjectId", auth, async (req, res) => {
  const included = Number(req.body.included);
  if (![0, 1].includes(included)) return res.status(400).json({ message: "Included must be 1 or 0." });
  const result = await query("UPDATE student_subjects SET included = ? WHERE teacher_id = ? AND student_id = ? AND subject_id = ?", [included, req.user.sub, req.params.studentId, req.params.subjectId]);
  res.json({ success: true, included: included === 1 });
});
app.post("/api/teacher/students/:id/subjects", auth, async (req, res) => {
  const studentId = Number(req.params.id);
  const subjectIds = Array.isArray(req.body.subject_ids) ? [...new Set(req.body.subject_ids.map(Number).filter(Boolean))] : [];
  const student = await query("SELECT id FROM students WHERE id = ? AND teacher_id = ?", [studentId, req.user.sub]);
  if (!student.rows.length) return res.status(404).json({ message: "Student not found." });
  await query("DELETE FROM student_subjects WHERE teacher_id = ? AND student_id = ?", [req.user.sub, studentId]);
  for (const subjectId of subjectIds) {
    const subject = await query("SELECT id FROM subjects WHERE id = ? AND teacher_id = ?", [subjectId, req.user.sub]);
    if (subject.rows.length) await query("INSERT INTO student_subjects (teacher_id, student_id, subject_id, included) VALUES (?, ?, ?, 1)", [req.user.sub, studentId, subjectId]);
  }
  await query("INSERT INTO audit_logs (teacher_id, action, details, ip_address) VALUES (?, 'student_subjects_updated', ?, ?)", [req.user.sub, `Student ${studentId} subject allocation updated`, req.ip]);
  res.json({ success: true, assigned: subjectIds.length });
});
app.get("/api/teacher/students/:id/subjects", auth, async (req, res) => {
  const student = await query("SELECT id FROM students WHERE id = ? AND teacher_id = ?", [req.params.id, req.user.sub]);
  if (!student.rows.length) return res.status(404).json({ message: "Student not found." });
  const result = await query("SELECT s.id, s.name, s.code, ss.included FROM student_subjects ss JOIN subjects s ON s.id = ss.subject_id WHERE ss.teacher_id = ? AND ss.student_id = ? ORDER BY s.name", [req.user.sub, req.params.id]);
  res.json({ success: true, items: result.rows });
});
app.delete("/api/teacher/students/:id/subjects/:subjectId", auth, async (req, res) => {
  await query("DELETE FROM student_subjects WHERE teacher_id = ? AND student_id = ? AND subject_id = ?", [req.user.sub, req.params.id, req.params.subjectId]);
  await query("INSERT INTO audit_logs (teacher_id, action, details, ip_address) VALUES (?, 'student_subject_removed', ?, ?)", [req.user.sub, `Subject ${req.params.subjectId} removed from student ${req.params.id}`, req.ip]);
  res.json({ success: true });
});

app.get("/api/teacher/examinations/:id/results", auth, async (req, res) => {
  const exam = await query("SELECT * FROM examinations WHERE id = ? AND teacher_id = ?", [req.params.id, req.user.sub]);
  if (!exam.rows.length) return res.status(404).json({ message: "Examination not found." });
  const marks = await query("SELECT m.*, s.name AS student_name, s.admission_number, s.stream, sub.name AS subject_name, sub.code AS subject_code FROM marks m JOIN students s ON s.id = m.student_id JOIN subjects sub ON sub.id = m.subject_id JOIN student_subjects ss ON ss.student_id = s.id AND ss.subject_id = sub.id WHERE m.teacher_id = ? AND m.examination_id = ? AND ss.included = 1 ORDER BY s.name, sub.name", [req.user.sub, req.params.id]);
  res.json({ success: true, examination: exam.rows[0], items: marks.rows });
});
app.get("/api/teacher/examinations", auth, async (req, res) => res.json({ success: true, items: (await query("SELECT * FROM examinations WHERE teacher_id = ? ORDER BY created_at DESC", [req.user.sub])).rows }));
app.post("/api/teacher/examinations", auth, async (req, res) => {
  const title = String(req.body.title || "").trim();
  if (!title) return res.status(400).json({ message: "Examination name is required." });
  if (!req.body.class_id) return res.status(400).json({ message: "Select a class for this examination." });
  const duplicate = await query("SELECT id FROM examinations WHERE teacher_id = ? AND lower(title) = lower(?) AND class_id = ?", [req.user.sub, title, req.body.class_id]);
  if (duplicate.rows.length) return res.status(409).json({ message: "This examination name already exists for the selected class." });
  const created = await query("INSERT INTO examinations (teacher_id, title, term_id, class_id, weight, max_marks) VALUES (?, ?, ?, ?, ?, ?)", [req.user.sub, title, req.body.term_id || null, req.body.class_id, Number(req.body.weight || 100), Number(req.body.max_marks || 100)]);
  const examId = Number(created.lastInsertRowid);
  const submittedGrading = Array.isArray(req.body.grading) ? req.body.grading : [];
  const grading = submittedGrading.length ? submittedGrading : [
    { grade: "A", min_marks: 80, max_marks: 100, points: 12, remark: "Excellent" },
    { grade: "B", min_marks: 70, max_marks: 79, points: 10, remark: "Very Good" },
    { grade: "C", min_marks: 60, max_marks: 69, points: 8, remark: "Good" },
    { grade: "D", min_marks: 50, max_marks: 59, points: 6, remark: "Fair / Average" },
    { grade: "E", min_marks: 0, max_marks: 49, points: 2, remark: "Needs Improvement" }
  ];
  for (const rule of grading) {
    if (!rule.grade || !Number.isFinite(Number(rule.min_marks)) || !Number.isFinite(Number(rule.max_marks))) continue;
    await query("INSERT OR IGNORE INTO examination_grading (teacher_id, examination_id, grade, min_marks, max_marks, points, remark) VALUES (?, ?, ?, ?, ?, ?, ?)", [req.user.sub, examId, String(rule.grade).toUpperCase(), Number(rule.min_marks), Number(rule.max_marks), rule.points === undefined ? null : Number(rule.points), rule.remark || null]);
  }
  res.status(201).json({ success: true, id: examId, message: "Examination saved successfully." });
});
app.put("/api/teacher/examinations/:id/grading", auth, async (req, res) => {
  const exam = await query("SELECT id FROM examinations WHERE id = ? AND teacher_id = ?", [req.params.id, req.user.sub]);
  if (!exam.rows.length) return res.status(404).json({ message: "Examination not found." });
  const grading = Array.isArray(req.body.grading) ? req.body.grading : [];
  await query("DELETE FROM examination_grading WHERE teacher_id = ? AND examination_id = ?", [req.user.sub, req.params.id]);
  for (const rule of grading) {
    if (!rule.grade || !Number.isFinite(Number(rule.min_marks)) || !Number.isFinite(Number(rule.max_marks))) continue;
    await query("INSERT INTO examination_grading (teacher_id, examination_id, grade, min_marks, max_marks, points, remark) VALUES (?, ?, ?, ?, ?, ?, ?)", [req.user.sub, req.params.id, String(rule.grade).toUpperCase(), Number(rule.min_marks), Number(rule.max_marks), rule.points === undefined ? null : Number(rule.points), rule.remark || null]);
  }
  res.json({ success: true, message: "Examination grading updated successfully." });
});
app.get("/api/teacher/examinations/:id/grading", auth, async (req, res) => res.json({ success: true, items: (await query("SELECT * FROM examination_grading WHERE teacher_id = ? AND examination_id = ? ORDER BY min_marks DESC", [req.user.sub, req.params.id])).rows }));

app.get("/api/teacher/examinations/:id/subject/:subjectId/students", auth, async (req, res) => {
  const exam = await query("SELECT id, class_id FROM examinations WHERE id = ? AND teacher_id = ?", [req.params.id, req.user.sub]);
  if (!exam.rows.length) return res.status(404).json({ message: "Examination not found." });
  const subject = await query("SELECT id, name FROM subjects WHERE id = ? AND teacher_id = ?", [req.params.subjectId, req.user.sub]);
  if (!subject.rows.length) return res.status(404).json({ message: "Subject not found." });
  const students = await query("SELECT s.* FROM students s JOIN student_subjects ss ON ss.student_id = s.id WHERE s.teacher_id = ? AND ss.teacher_id = ? AND ss.subject_id = ? AND ss.included = 1 AND s.status = 'active' AND (? IS NULL OR s.class_id = ?) ORDER BY s.name", [req.user.sub, req.user.sub, req.params.subjectId, exam.rows[0].class_id, exam.rows[0].class_id]);
  const items = [];
  for (const student of students.rows) {
    const mark = await query("SELECT marks, percentage, cbc_rating, teacher_comment FROM marks WHERE teacher_id = ? AND examination_id = ? AND student_id = ? AND subject_id = ?", [req.user.sub, req.params.id, student.id, req.params.subjectId]);
    items.push({ ...student, mark: mark.rows[0] || null });
  }
  res.json({ success: true, subject: subject.rows[0], items });
});

app.post("/api/teacher/examinations/:id/marks", auth, async (req, res) => {
  const examId = Number(req.params.id);
  const exam = await query("SELECT id FROM examinations WHERE id = ? AND teacher_id = ?", [examId, req.user.sub]);
  if (!exam.rows.length) return res.status(404).json({ message: "Examination not found." });
  const records = Array.isArray(req.body.records) ? req.body.records : [];
  let saved = 0;
  for (const record of records) {
    if (!record.student_id || !record.subject_id || !Number.isFinite(Number(record.marks))) continue;
    const assigned = await query("SELECT id FROM student_subjects WHERE teacher_id = ? AND student_id = ? AND subject_id = ? AND included = 1", [req.user.sub, record.student_id, record.subject_id]);
    if (!assigned.rows.length) continue;
    const percentage = Number(record.percentage ?? record.marks);
    const cbcRating = String(record.cbc_rating || "").trim() || null;
    const teacherComment = String(record.teacher_comment || "").trim() || null;
    let finalComment = teacherComment;
    if (!finalComment) {
      const gradingRule = await query("SELECT * FROM examination_grading WHERE teacher_id = ? AND examination_id = ? AND ? >= min_marks AND ? <= max_marks ORDER BY min_marks DESC LIMIT 1", [req.user.sub, examId, percentage, percentage]);
      if (gradingRule.rows.length) finalComment = gradingRule.rows[0].remark || `Grade ${gradingRule.rows[0].grade}`;
      else {
        const defaultGrade = percentage >= 80 ? ["A", "Excellent"] : percentage >= 70 ? ["B", "Very Good"] : percentage >= 60 ? ["C", "Good"] : percentage >= 50 ? ["D", "Fair / Average"] : ["E", "Needs Improvement"];
        finalComment = defaultGrade.join(" - ");
      }
    }
    await query("INSERT INTO marks (teacher_id, examination_id, student_id, subject_id, marks, percentage, cbc_rating, teacher_comment) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(examination_id, student_id, subject_id) DO UPDATE SET marks = excluded.marks, percentage = excluded.percentage, cbc_rating = excluded.cbc_rating, teacher_comment = excluded.teacher_comment", [req.user.sub, examId, record.student_id, record.subject_id, Number(record.marks), percentage, cbcRating, finalComment]);
    saved++;
  }
  res.json({ success: true, saved });
});

app.get("/api/teacher/examinations/:id/missing-marks", auth, async (req, res) => {
  const examId = Number(req.params.id);
  const exam = await query("SELECT * FROM examinations WHERE id = ? AND teacher_id = ?", [examId, req.user.sub]);
  if (!exam.rows.length) return res.status(404).json({ message: "Examination not found." });
  const classId = exam.rows[0].class_id;
  const students = await query("SELECT * FROM students WHERE teacher_id = ? AND status = 'active' AND (? IS NULL OR class_id = ?) ORDER BY name", [req.user.sub, classId, classId]);
  const missing = [];
  let required = 0;
  let completed = 0;
  let exempted = 0;
  for (const student of students.rows) {
    const assignments = await query("SELECT ss.*, s.name AS subject_name FROM student_subjects ss JOIN subjects s ON s.id = ss.subject_id WHERE ss.teacher_id = ? AND ss.student_id = ?", [req.user.sub, student.id]);
    for (const assignment of assignments.rows) {
      if (Number(assignment.included) !== 1) { exempted++; continue; }
      required++;
      const mark = await query("SELECT marks FROM marks WHERE teacher_id = ? AND examination_id = ? AND student_id = ? AND subject_id = ?", [req.user.sub, examId, student.id, assignment.subject_id]);
      if (mark.rows.length) completed++;
      else missing.push({ student_id: student.id, student_name: student.name, subject_id: assignment.subject_id, subject_name: assignment.subject_name });
    }
  }
  let performance = null;
  if (missing.length === 0) {
    const markRows = await query("SELECT m.marks, m.percentage, m.cbc_rating, m.teacher_comment, s.name AS student_name, sub.name AS subject_name FROM marks m JOIN students s ON s.id = m.student_id JOIN subjects sub ON sub.id = m.subject_id WHERE m.teacher_id = ? AND m.examination_id = ?", [req.user.sub, examId]);
    const values = markRows.rows.map((row) => Number(row.percentage ?? row.marks));
    const mean = values.length ? values.reduce((sum, value) => sum + value, 0) / values.length : 0;
    performance = { mean: Math.round(mean * 100) / 100, highest: values.length ? Math.max(...values) : null, lowest: values.length ? Math.min(...values) : null, rows: markRows.rows };
  }
  res.json({ success: true, total_students: students.rows.length, required, completed, missing_entries: missing.length, exempted, missing, completion_percentage: required ? Math.round(completed * 100 / required) : 100, performance });
});

app.get("/api/teacher/performance/advanced", auth, async (req, res) => {
  const classId = req.query.class_id ? Number(req.query.class_id) : null;
  const stream = req.query.stream ? String(req.query.stream) : null;
  const compareExamIds = String(req.query.compare || "").split(',').map(Number).filter(Boolean);
  const studentWhere = [req.user.sub];
  let studentSql = "SELECT id, name, admission_number, class_id, stream FROM students WHERE teacher_id = ? AND status = 'active'";
  if (classId) { studentSql += " AND class_id = ?"; studentWhere.push(classId); }
  if (stream) { studentSql += " AND stream = ?"; studentWhere.push(stream); }
  const students = await query(studentSql, studentWhere);
  const examFilter = compareExamIds.length ? ` AND e.id IN (${compareExamIds.map(() => '?').join(',')})` : "";
  const examArgs = compareExamIds.length ? compareExamIds : [];
  const examRows = await query(`SELECT id, title, weight, max_marks FROM examinations WHERE teacher_id = ?${compareExamIds.length ? ` AND id IN (${compareExamIds.map(() => '?').join(',')})` : ''} ORDER BY created_at`, [req.user.sub, ...examArgs]);
  const studentResults = [];
  const subjectTotals = new Map();
  for (const student of students.rows) {
    let weightedTotal = 0;
    let totalWeight = 0;
    const subjectScores = new Map();
    const examinationScores = [];
    for (const exam of examRows.rows) {
      let weightedExam = 0;
      let examCount = 0;
      const markRows = await query("SELECT m.*, s.name AS subject_name FROM marks m JOIN subjects s ON s.id = m.subject_id WHERE m.teacher_id = ? AND m.examination_id = ? AND m.student_id = ?", [req.user.sub, exam.id, student.id]);
      for (const mark of markRows.rows) {
        const raw = Number(mark.percentage ?? mark.marks);
        const normalized = Number.isFinite(raw) ? raw : 0;
        weightedExam += normalized;
        examCount++;
        if (!subjectScores.has(mark.subject_name)) subjectScores.set(mark.subject_name, []);
        subjectScores.get(mark.subject_name).push(normalized);
        if (!subjectTotals.has(mark.subject_name)) subjectTotals.set(mark.subject_name, []);
        subjectTotals.get(mark.subject_name).push(normalized);
      }
      const examMean = examCount ? weightedExam / examCount : null;
      if (examMean !== null) {
        examinationScores.push({ examination_id: exam.id, title: exam.title, weight: Number(exam.weight), mean: examMean });
        weightedTotal += examMean * Number(exam.weight) / 100;
        totalWeight += Number(exam.weight);
      }
    }
    const subjectMeans = [...subjectScores].map(([subject, values]) => ({ subject, mean: values.reduce((a, b) => a + b, 0) / values.length }));
    const average = totalWeight ? weightedTotal : 0;
    studentResults.push({ ...student, average: Math.round(average * 100) / 100, examinations: examinationScores, subjects: subjectMeans, missing: false });
  }
  const sortedAll = [...studentResults].sort((a, b) => b.average - a.average);
  let previousScore = null;
  let previousPosition = 0;
  sortedAll.forEach((student, index) => {
    if (previousScore === null || student.average !== previousScore) previousPosition = index + 1;
    student.class_position = previousPosition;
    previousScore = student.average;
  });
  const streamGroups = new Map();
  for (const student of sortedAll) {
    const key = student.stream || "No stream";
    if (!streamGroups.has(key)) streamGroups.set(key, []);
    streamGroups.get(key).push(student);
  }
  const streamRanks = [];
  for (const [streamName, items] of streamGroups) {
    let previous = null;
    let position = 0;
    items.sort((a, b) => b.average - a.average).forEach((student, index) => {
      if (previous === null || student.average !== previous) position = index + 1;
      student.stream_position = position;
      previous = student.average;
    });
    streamRanks.push({ stream: streamName, mean: items.length ? items.reduce((sum, item) => sum + item.average, 0) / items.length : 0, students: items });
  }
  const subjectComparison = [...subjectTotals].map(([subject, values]) => ({ subject, mean: values.length ? values.reduce((a, b) => a + b, 0) / values.length : 0, highest: values.length ? Math.max(...values) : null, lowest: values.length ? Math.min(...values) : null })).sort((a, b) => b.mean - a.mean);
  res.json({ success: true, examinations: examRows.rows, students: sortedAll, streams: streamRanks, subjects: subjectComparison, highest: sortedAll[0] || null, lowest: [...sortedAll].sort((a, b) => a.average - b.average)[0] || null, class_mean: sortedAll.length ? sortedAll.reduce((sum, student) => sum + student.average, 0) / sortedAll.length : 0 });
});

app.get("/api/teacher/performance", auth, async (req, res) => {
  const classId = req.query.class_id ? Number(req.query.class_id) : null;
  const stream = req.query.stream ? String(req.query.stream) : null;
  let sql = "SELECT m.*, s.name AS subject_name, st.name AS student_name, st.class_id, st.stream FROM marks m JOIN subjects s ON s.id = m.subject_id JOIN students st ON st.id = m.student_id WHERE m.teacher_id = ?";
  const args = [req.user.sub];
  if (classId) { sql += " AND st.class_id = ?"; args.push(classId); }
  if (stream) { sql += " AND st.stream = ?"; args.push(stream); }
  const marks = await query(sql, args);
  if (!marks.rows.length) return res.json({ success: true, overall: null, subjects: [], students: [], stream_comparison: [], subject_comparison: [] });
  const subjectMap = new Map();
  const studentMap = new Map();
  for (const mark of marks.rows) {
    const score = Number(mark.marks);
    if (!subjectMap.has(mark.subject_name)) subjectMap.set(mark.subject_name, []);
    subjectMap.get(mark.subject_name).push(score);
    if (!studentMap.has(mark.student_name)) studentMap.set(mark.student_name, []);
    studentMap.get(mark.student_name).push(score);
  }
  const average = (values) => values.reduce((sum, value) => sum + value, 0) / values.length;
  const subjects = [...subjectMap].map(([subject, values]) => ({ subject, mean: Math.round(average(values) * 100) / 100, highest: Math.max(...values), lowest: Math.min(...values), count: values.length })).sort((a, b) => b.mean - a.mean);
  const students = [...studentMap].map(([student, values]) => ({ student, mean: Math.round(average(values) * 100) / 100, highest: Math.max(...values), lowest: Math.min(...values), count: values.length })).sort((a, b) => b.mean - a.mean);
  const allValues = marks.rows.map((mark) => Number(mark.marks));
  res.json({ success: true, overall: { mean: Math.round(average(allValues) * 100) / 100, highest: Math.max(...allValues), lowest: Math.min(...allValues) }, subjects, students, highest_student: students[0] || null, lowest_student: [...students].sort((a, b) => a.mean - b.mean)[0] || null, subject_comparison: subjects, stream_comparison: stream ? [{ stream, mean: average(allValues) }] : [] });
});

app.get("/api/teacher/students/:id/report", auth, async (req, res) => {
  const student = await query("SELECT * FROM students WHERE id = ? AND teacher_id = ?", [req.params.id, req.user.sub]);
  if (!student.rows.length) return res.status(404).json({ message: "Student not found." });
  const marks = await query("SELECT m.*, s.name AS subject_name, e.title AS examination_title FROM marks m JOIN subjects s ON s.id = m.subject_id JOIN examinations e ON e.id = m.examination_id WHERE m.teacher_id = ? AND m.student_id = ? ORDER BY m.created_at DESC", [req.user.sub, req.params.id]);
  const total = marks.rows.reduce((sum, mark) => sum + Number(mark.marks), 0);
  const includedMarks = [];
  for (const mark of marks.rows) {
    const assignment = await query("SELECT included FROM student_subjects WHERE teacher_id = ? AND student_id = ? AND subject_id = ?", [req.user.sub, req.params.id, mark.subject_id]);
    if (assignment.rows.length && Number(assignment.rows[0].included) === 1) includedMarks.push(mark);
  }
  const includedTotal = includedMarks.reduce((sum, mark) => sum + Number(mark.percentage ?? mark.marks), 0);
  const average = includedMarks.length ? includedTotal / includedMarks.length : 0;
  const gradingRows = await query("SELECT grade, min_marks, max_marks, points, remark FROM examination_grading WHERE teacher_id = ? ORDER BY min_marks DESC", [req.user.sub]);
  const gradeRule = gradingRows.rows.find((rule) => average >= Number(rule.min_marks) && average <= Number(rule.max_marks));
  res.json({ success: true, student: student.rows[0], marks: includedMarks, excluded_marks: marks.rows.filter((mark) => !includedMarks.includes(mark)), total_marks: includedTotal, average: Math.round(average * 100) / 100, grade: gradeRule?.grade || null, points: gradeRule?.points ?? null, comment: gradeRule?.remark || null, grading_basis: "average_of_included_subjects", generated_at: new Date().toISOString() });
});

app.post("/api/admin/login", async (req, res) => {
  const password = String(req.body.password || "");
  if (password !== "404040") {
    return res.status(401).json({ message: "Invalid administrator password." });
  }
  const token = signToken({ sub: 0, sid: crypto.randomUUID(), role: "admin", name: "Administrator" });
  res.json({ success: true, token, user: { name: "Administrator", role: "admin" } });
});

app.get("/api/admin/dashboard", auth, requireAdmin, async (_req, res) => {
  const [teachers, students, classes, payments, sms] = await Promise.all([
    query("SELECT COUNT(*) AS count FROM teachers"),
    query("SELECT COUNT(*) AS count FROM students"),
    query("SELECT COUNT(*) AS count FROM classes"),
    query("SELECT COUNT(*) AS count FROM payments"),
    query("SELECT COUNT(*) AS count FROM sms_messages"),
  ]);
  res.json({ success: true, metrics: { teachers: teachers.rows[0].count, students: students.rows[0].count, classes: classes.rows[0].count, payments: payments.rows[0].count, sms: sms.rows[0].count } });
});

app.get("/api/admin/teachers/:id/storage", auth, requireAdmin, async (req, res) => {
  const teacherId = Number(req.params.id);
  const tables = ["schools", "academic_years", "terms", "classes", "class_streams", "subjects", "students", "attendance", "examinations", "marks", "sms_messages", "sms_transactions", "payments", "sessions", "audit_logs", "student_change_logs"];
  let bytes = 0;
  let records = 0;
  for (const table of tables) {
    try {
      const result = await query(`SELECT * FROM ${table} WHERE teacher_id = ?`, [teacherId]);
      records += result.rows.length;
      for (const row of result.rows) bytes += Buffer.byteLength(JSON.stringify(row), "utf8");
    } catch {}
  }
  const kb = bytes / 1024;
  const mb = kb / 1024;
  const gb = mb / 1024;
  const display = gb >= 1 ? `${gb.toFixed(2)} GB` : mb >= 1 ? `${mb.toFixed(2)} MB` : `${kb.toFixed(2)} KB`;
  res.json({ success: true, teacher_id: teacherId, bytes, kb: Math.round(kb * 100) / 100, mb: Math.round(mb * 100) / 100, gb: Math.round(gb * 10000) / 10000, display, records });
});

app.get("/api/admin/teachers", auth, requireAdmin, async (_req, res) => {
  const result = await query("SELECT id, name, phone, email, school_name, school_location, school_phone, status, max_sessions, device_allowance, sms_balance, trial_start, trial_end, subscription_end, otp_login_required, phone_verified, created_at FROM teachers ORDER BY created_at DESC");
  res.json({ success: true, items: result.rows });
});
app.put("/api/admin/teachers/:id", auth, requireAdmin, async (req, res) => {
  const teacherId = Number(req.params.id);
  const current = await query("SELECT * FROM teachers WHERE id = ?", [teacherId]);
  if (!current.rows.length) return res.status(404).json({ message: "Teacher account not found." });
  const before = current.rows[0];
  const fields = { name: "name", phone: "phone", email: "email", school_name: "school_name", school_location: "school_location", school_phone: "school_phone", sms_balance: "sms_balance", trial_end: "trial_end", subscription_end: "subscription_end", device_allowance: "device_allowance", max_sessions: "max_sessions", otp_login_required: "otp_login_required", phone_verified: "phone_verified" };
  for (const [bodyKey, column] of Object.entries(fields)) {
    if (!Object.prototype.hasOwnProperty.call(req.body, bodyKey)) continue;
    await query(`UPDATE teachers SET ${column} = ? WHERE id = ?`, [req.body[bodyKey] === "" ? null : req.body[bodyKey], teacherId]);
  }
  await query("INSERT INTO audit_logs (teacher_id, action, details, ip_address) VALUES (?, 'admin_teacher_edit', 'Administrator edited teacher account', ?)", [teacherId, req.ip]);
  res.json({ success: true, id: teacherId });
});
app.post("/api/admin/teachers/:id/trial-days", auth, requireAdmin, async (req, res) => {
  const teacherId = Number(req.params.id);
  const days = Number(req.body.days);
  if (!Number.isInteger(days) || days < 0) return res.status(400).json({ message: "Trial days must be zero or more." });
  const teacher = await query("SELECT trial_end FROM teachers WHERE id = ?", [teacherId]);
  if (!teacher.rows.length) return res.status(404).json({ message: "Teacher account not found." });
  const base = new Date(teacher.rows[0].trial_end);
  const trialEnd = new Date(Math.max(Date.now(), base.getTime()) + days * 86400000).toISOString();
  await query("UPDATE teachers SET trial_end = ?, trial_days_extra = ? WHERE id = ?", [trialEnd, days, teacherId]);
  await query("INSERT INTO audit_logs (teacher_id, action, details, ip_address) VALUES (?, 'trial_extended', ?, ?)", [teacherId, `Trial extended by ${days} days`, req.ip]);
  res.json({ success: true, trial_end: trialEnd });
});
app.post("/api/admin/teachers/:id/suspend", auth, requireAdmin, async (req, res) => {
  await query("UPDATE teachers SET status = 'suspended' WHERE id = ?", [req.params.id]);
  await query("UPDATE sessions SET active = 0, ended_at = CURRENT_TIMESTAMP WHERE teacher_id = ?", [req.params.id]);
  await query("INSERT INTO audit_logs (teacher_id, action, details, ip_address) VALUES (?, 'account_suspended', 'Account suspended by administrator', ?)", [req.params.id, req.ip]);
  res.json({ success: true, status: "suspended" });
});
app.post("/api/admin/teachers/:id/restore", auth, requireAdmin, async (req, res) => {
  await query("UPDATE teachers SET status = 'active' WHERE id = ?", [req.params.id]);
  await query("INSERT INTO audit_logs (teacher_id, action, details, ip_address) VALUES (?, 'account_restored', 'Account restored by administrator', ?)", [req.params.id, req.ip]);
  res.json({ success: true, status: "active" });
});
app.post("/api/admin/teachers/:id/devices", auth, requireAdmin, async (req, res) => {
  const amount = Number(req.body.allowance);
  if (!Number.isInteger(amount) || amount < 1) return res.status(400).json({ message: "Device allowance must be at least 1." });
  await query("UPDATE teachers SET device_allowance = ?, max_sessions = ? WHERE id = ?", [amount, amount, req.params.id]);
  await query("INSERT INTO audit_logs (teacher_id, action, details, ip_address) VALUES (?, 'device_allowance_changed', ?, ?)", [req.params.id, `Device allowance set to ${amount}`, req.ip]);
  res.json({ success: true, device_allowance: amount });
});


app.put("/api/admin/sms-wallet/:teacherId", auth, requireAdmin, async (req, res) => {
  const teacherId = Number(req.params.teacherId);
  const balance = Number(req.body.balance);
  if (!teacherId || !Number.isFinite(balance) || balance < 0) return res.status(400).json({ message: "Valid teacher and SMS balance are required." });
  const teacher = await query("SELECT id FROM teachers WHERE id = ?", [teacherId]);
  if (!teacher.rows.length) return res.status(404).json({ message: "Teacher account not found." });
  await query("INSERT INTO sms_wallets (teacher_id, balance) VALUES (?, ?) ON CONFLICT(teacher_id) DO UPDATE SET balance = excluded.balance, updated_at = CURRENT_TIMESTAMP", [teacherId, balance]);
  await query("UPDATE teachers SET sms_balance = ? WHERE id = ?", [balance, teacherId]);
  await query("INSERT INTO sms_transactions (teacher_id, type, amount, balance_after, reference) VALUES (?, 'admin_set_balance', ?, ?, 'admin')", [teacherId, balance, balance]);
  res.json({ success: true, balance });
});

app.post("/api/admin/sms-wallet/:teacherId/topup", auth, requireAdmin, async (req, res) => {
  const teacherId = Number(req.params.teacherId);
  const amount = Number(req.body.amount);
  if (!teacherId || !Number.isFinite(amount) || amount <= 0) return res.status(400).json({ message: "Valid teacher and SMS amount are required." });
  const teacher = await query("SELECT id FROM teachers WHERE id = ?", [teacherId]);
  if (!teacher.rows.length) return res.status(404).json({ message: "Teacher account not found." });
  const wallet = await query("SELECT balance FROM sms_wallets WHERE teacher_id = ?", [teacherId]);
  const balanceAfter = Number(wallet.rows[0]?.balance || 0) + amount;
  await query("INSERT INTO sms_wallets (teacher_id, balance) VALUES (?, ?) ON CONFLICT(teacher_id) DO UPDATE SET balance = excluded.balance, updated_at = CURRENT_TIMESTAMP", [teacherId, balanceAfter]);
  await query("UPDATE teachers SET sms_balance = ? WHERE id = ?", [balanceAfter, teacherId]);
  await query("INSERT INTO sms_transactions (teacher_id, type, amount, balance_after, reference) VALUES (?, 'admin_topup', ?, ?, 'admin')", [teacherId, amount, balanceAfter]);
  res.json({ success: true, balance: balanceAfter });
});

app.post("/api/admin/sms/count", auth, requireAdmin, async (req, res) => {
  const message = String(req.body.message || "");
  const recipients = Number(req.body.recipients || 1);
  if (!message) return res.status(400).json({ message: "Message is required." });
  if (!Number.isInteger(recipients) || recipients < 1) return res.status(400).json({ message: "Recipient count must be a positive integer." });
  const smsData = await smsSegments(message);
  res.json({ success: true, ...smsData, recipients, total_sms: smsData.segments * recipients });
});

app.get("/api/admin/settings", auth, requireAdmin, async (_req, res) => {
  const result = await query("SELECT * FROM platform_settings WHERE id = 1");
  res.json({ success: true, settings: result.rows[0] });
});
app.put("/api/admin/settings", auth, requireAdmin, async (req, res) => {
  const otpNew = Number(req.body.otp_new_accounts);
  const otpLogin = Number(req.body.otp_login_default);
  const subscription30 = Number(req.body.subscription_30_day);
  const smsPrice = Number(req.body.sms_price);
  const extraDevice = Number(req.body.extra_device_price);
  if ([otpNew, otpLogin].some((value) => ![0, 1].includes(value)) || [subscription30, smsPrice, extraDevice].some((value) => !Number.isFinite(value) || value < 0)) {
    return res.status(400).json({ message: "Invalid platform settings." });
  }
  await query("UPDATE platform_settings SET otp_new_accounts = ?, otp_login_default = ?, subscription_30_day = ?, sms_price = ?, extra_device_price = ? WHERE id = 1", [otpNew, otpLogin, subscription30, smsPrice, extraDevice]);
  res.json({ success: true, settings: { otp_new_accounts: otpNew, otp_login_default: otpLogin, subscription_30_day: subscription30, sms_price: smsPrice, extra_device_price: extraDevice } });
});

app.get("/api/admin/sms/rules", auth, requireAdmin, async (_req, res) => {
  const result = await query("SELECT * FROM sms_counting_rules WHERE id = 1");
  res.json({ success: true, rules: result.rows[0] });
});
app.put("/api/admin/sms/rules", auth, requireAdmin, async (req, res) => {
  const gsmSingle = Number(req.body.gsm_single);
  const gsmConcat = Number(req.body.gsm_concat);
  const unicodeSingle = Number(req.body.unicode_single);
  const unicodeConcat = Number(req.body.unicode_concat);
  if (![gsmSingle, gsmConcat, unicodeSingle, unicodeConcat].every((value) => Number.isInteger(value) && value > 0)) {
    return res.status(400).json({ message: "SMS rule values must be positive integers." });
  }
  await query("UPDATE sms_counting_rules SET gsm_single = ?, gsm_concat = ?, unicode_single = ?, unicode_concat = ?, updated_at = CURRENT_TIMESTAMP WHERE id = 1", [gsmSingle, gsmConcat, unicodeSingle, unicodeConcat]);
  res.json({ success: true, rules: { gsm_single: gsmSingle, gsm_concat: gsmConcat, unicode_single: unicodeSingle, unicode_concat: unicodeConcat } });
});

app.get("/api/admin/sessions", auth, requireAdmin, async (_req, res) => res.json({ success: true, items: (await query("SELECT s.*, t.name AS teacher_name, t.phone FROM sessions s JOIN teachers t ON t.id = s.teacher_id ORDER BY s.created_at DESC LIMIT 500")).rows }));
app.post("/api/admin/sessions/:id/terminate", auth, requireAdmin, async (req, res) => {
  await query("UPDATE sessions SET active = 0, ended_at = CURRENT_TIMESTAMP WHERE id = ?", [req.params.id]);
  res.json({ success: true });
});

app.get("/api/docs", (_req, res) => {
  res.json({
    name: "MARK BOOK API",
    version: "2.0",
    endpoints: [
      "POST /api/teacher/otp/request",
      "POST /api/teacher/otp/verify",
      "POST /api/teacher/login",
      "GET /api/teacher/dashboard",
      "GET|POST /api/teacher/academic-years",
      "GET /api/teacher/terms",
      "GET|POST /api/teacher/classes",
      "GET|POST /api/teacher/students",
      "GET|POST /api/teacher/subjects",
      "POST /api/teacher/attendance",
      "GET|POST /api/teacher/examinations",
      "POST /api/teacher/examinations/:id/marks",
      "GET /api/teacher/examinations/:id/missing-marks",
      "GET /api/teacher/students/:id/report",
      "POST /api/send-sms",
      "POST /api/send-sms/bulk",
      "POST /api/stk-push",
      "GET /api/status",
      "POST /api/admin/login"
    ]
  });
});

async function purgeExpiredRecycle() {
  const now = new Date().toISOString();
  const expired = await query("SELECT * FROM recycle_bin WHERE restored_at IS NULL AND purge_at <= ?", [now]);
  for (const record of expired.rows) {
    if (record.entity_type === "student") {
      await query("DELETE FROM attendance WHERE student_id = ? AND teacher_id = ?", [record.entity_id, record.teacher_id]);
      await query("DELETE FROM marks WHERE student_id = ? AND teacher_id = ?", [record.entity_id, record.teacher_id]);
      await query("DELETE FROM student_subjects WHERE student_id = ? AND teacher_id = ?", [record.entity_id, record.teacher_id]);
      await query("DELETE FROM students WHERE id = ? AND teacher_id = ?", [record.entity_id, record.teacher_id]);
    }
    if (record.entity_type === "class") {
      await query("DELETE FROM class_streams WHERE class_id = ? AND teacher_id = ?", [record.entity_id, record.teacher_id]);
      await query("DELETE FROM attendance WHERE class_id = ? AND teacher_id = ?", [record.entity_id, record.teacher_id]);
      await query("DELETE FROM examinations WHERE class_id = ? AND teacher_id = ?", [record.entity_id, record.teacher_id]);
      await query("DELETE FROM classes WHERE id = ? AND teacher_id = ?", [record.entity_id, record.teacher_id]);
    }
    if (record.entity_type === "exam") {
      await query("DELETE FROM marks WHERE examination_id = ? AND teacher_id = ?", [record.entity_id, record.teacher_id]);
      await query("DELETE FROM examinations WHERE id = ? AND teacher_id = ?", [record.entity_id, record.teacher_id]);
    }
    if (record.entity_type === "stream") await query("DELETE FROM class_streams WHERE id = ? AND teacher_id = ?", [record.entity_id, record.teacher_id]);
  }
  await query("DELETE FROM recycle_bin WHERE purge_at <= ?", [now]);
}
if (process.env.VERCEL !== "1") setInterval(purgeExpiredRecycle, 24 * 60 * 60 * 1000);

app.use((error, _req, res, _next) => {
  const raw = String(error?.message || "");
  if (/SQLITE|LIBSQL|SQL_|DUPLICATE|UNIQUE constraint|no such column|cannot be null/i.test(raw)) return res.status(400).json({ message: "Could not save the data. Check required fields and try again." });
  res.status(error.status || 500).json({ message: raw && !raw.includes("Cannot read") ? raw : "Request could not be completed." });
});

let initializationPromise;
async function ensureDatabase() {
  if (!initializationPromise) initializationPromise = initializeDatabase();
  return initializationPromise;
}

if (process.env.VERCEL === "1") {
  module.exports = app;
  module.exports.ensureDatabase = ensureDatabase;
} else {
  ensureDatabase().then(() => {
    app.listen(PORT, () => console.log(`MARK BOOK API listening on http://localhost:${PORT}`));
  }).catch((error) => { console.error("Database initialization failed:", error); process.exit(1); });
}
