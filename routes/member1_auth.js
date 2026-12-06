// ============================================================
// MEMBER 1  -  F1: Registration & login with roles
//              F2: Session expiry (30 min) and route protection
// ============================================================
const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const db = require('../db');

const SECRET = process.env.JWT_SECRET || 'dev-secret-change-me';
const SESSION_MINUTES = 30;
const router = express.Router();

// ---------- helpers ----------
function startSession(res, user) {
  // F2: token AND cookie both expire after 30 minutes
  const token = jwt.sign({ id: user.id, role: user.role }, SECRET, { expiresIn: `${SESSION_MINUTES}m` });
  res.cookie('token', token, { httpOnly: true, sameSite: 'lax', maxAge: SESSION_MINUTES * 60 * 1000 });
}
const publicUser = u => ({ id: u.id, name: u.name, email: u.email, role: u.role });

// ---------- F1: register / login ----------
// Students self-register. Role is NEVER read from the request body -> always 'student'.
// Teachers exist only via seed.js.
router.post('/register', (req, res) => {
  const { name, email, password } = req.body || {};
  if (!name || !email || !password) return res.status(400).json({ error: 'name, email and password are required' });
  if (!/^\S+@\S+\.\S+$/.test(email)) return res.status(400).json({ error: 'Invalid email' });
  if (password.length < 6) return res.status(400).json({ error: 'Password must be at least 6 characters' });

  if (db.prepare('SELECT id FROM users WHERE email=?').get(email.toLowerCase()))
    return res.status(409).json({ error: 'Email already registered' });

  const hash = bcrypt.hashSync(password, 10); // passwords hashed
  const id = db.prepare('INSERT INTO users (name,email,password_hash,role) VALUES (?,?,?,?)')
    .run(name.trim(), email.toLowerCase(), hash, 'student').lastInsertRowid;

  const user = db.prepare('SELECT * FROM users WHERE id=?').get(id);
  startSession(res, user);
  res.status(201).json({ user: publicUser(user) });
});

router.post('/login', (req, res) => {
  const { email, password } = req.body || {};
  const user = email && db.prepare('SELECT * FROM users WHERE email=?').get(email.toLowerCase());
  if (!user || !bcrypt.compareSync(password || '', user.password_hash))
    return res.status(401).json({ error: 'Invalid email or password' });
  startSession(res, user);
  res.json({ user: publicUser(user) });
});

router.post('/logout', (req, res) => { res.clearCookie('token'); res.json({ ok: true }); });

router.get('/me', (req, res) => {
  if (!req.user) return res.status(401).json({ error: req.authError || 'Login required' });
  res.json({ user: req.user });
});

// ---------- F2: session check + route protection ----------
// Runs on every request: reads cookie (or Bearer header), verifies signature + expiry.
function attachUser(req, res, next) {
  const bearer = (req.header('authorization') || '').replace(/^Bearer /, '');
  const token = req.cookies?.token || bearer;
  if (!token) return next();
  try {
    const payload = jwt.verify(token, SECRET);          // throws if expired (>30 min) or tampered
    req.user = db.prepare('SELECT id,name,email,role FROM users WHERE id=?').get(payload.id);
  } catch (e) {
    req.authError = e.name === 'TokenExpiredError' ? 'Session expired, please log in again' : 'Invalid session';
    res.clearCookie('token');
  }
  next();
}

const requireAuth = (req, res, next) =>
  req.user ? next() : res.status(401).json({ error: req.authError || 'Login required' });

// Teacher routes -> requireRole('teacher'); student routes -> requireRole('student')
const requireRole = role => (req, res, next) => {
  if (!req.user) return res.status(401).json({ error: req.authError || 'Login required' });
  if (req.user.role !== role) return res.status(403).json({ error: `Forbidden: ${role} access only` });
  next();
};

// Same idea for HTML pages: redirect instead of JSON
const pageGuard = role => (req, res, next) => {
  if (!req.user) return res.redirect('/login.html?msg=' + encodeURIComponent(req.authError || 'Please log in'));
  if (req.user.role !== role) return res.redirect(req.user.role === 'teacher' ? '/teacher' : '/student');
  next();
};

module.exports = { router, attachUser, requireAuth, requireRole, pageGuard };
