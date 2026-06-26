const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const path = require('path');
const fs = require('fs');

const app = express();
const DB_FILE = path.join(__dirname, 'users.json');

// JSON "ma'lumotlar bazasi" bilan ishlash
function readUsers() {
  if (!fs.existsSync(DB_FILE)) return [];
  const raw = fs.readFileSync(DB_FILE, 'utf-8');
  return raw ? JSON.parse(raw) : [];
}

function writeUsers(users) {
  fs.writeFileSync(DB_FILE, JSON.stringify(users, null, 2));
}

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'public')));

app.use(session({
  secret: 'super-secret-key-change-me',
  resave: false,
  saveUninitialized: false,
  cookie: { maxAge: 1000 * 60 * 60 * 24 } // 1 kun
}));

// Middleware: login bo'lganligini tekshirish
function requireAuth(req, res, next) {
  if (req.session && req.session.userId) {
    return next();
  }
  return res.redirect('/login.html');
}

// --- API: ROYHATDAN O'TISH ---
app.post('/api/register', (req, res) => {
  const { fullname, email, password } = req.body;

  if (!fullname || !email || !password) {
    return res.status(400).json({ error: "Barcha maydonlarni to'ldiring" });
  }
  if (password.length < 6) {
    return res.status(400).json({ error: "Parol kamida 6 belgidan iborat bo'lishi kerak" });
  }

  const users = readUsers();
  const existing = users.find(u => u.email.toLowerCase() === email.toLowerCase());
  if (existing) {
    return res.status(400).json({ error: "Bu email allaqachon ro'yxatdan o'tgan" });
  }

  const hashed = bcrypt.hashSync(password, 10);
  const newUser = {
    id: Date.now(),
    fullname,
    email,
    password: hashed,
    createdAt: new Date().toISOString()
  };

  users.push(newUser);
  writeUsers(users);

  req.session.userId = newUser.id;
  req.session.fullname = newUser.fullname;

  res.json({ success: true, redirect: '/dashboard.html' });
});

// --- API: LOGIN ---
app.post('/api/login', (req, res) => {
  const { email, password } = req.body;

  if (!email || !password) {
    return res.status(400).json({ error: 'Email va parolni kiriting' });
  }

  const users = readUsers();
  const user = users.find(u => u.email.toLowerCase() === email.toLowerCase());
  if (!user) {
    return res.status(400).json({ error: "Email yoki parol noto'g'ri" });
  }

  const match = bcrypt.compareSync(password, user.password);
  if (!match) {
    return res.status(400).json({ error: "Email yoki parol noto'g'ri" });
  }

  req.session.userId = user.id;
  req.session.fullname = user.fullname;

  res.json({ success: true, redirect: '/dashboard.html' });
});

// --- API: LOGOUT ---
app.post('/api/logout', (req, res) => {
  req.session.destroy(() => {
    res.json({ success: true, redirect: '/login.html' });
  });
});

// --- API: Joriy foydalanuvchi ma'lumotlari ---
app.get('/api/me', (req, res) => {
  if (!req.session.userId) {
    return res.status(401).json({ error: 'Login qilinmagan' });
  }
  res.json({ fullname: req.session.fullname });
});

// --- Himoyalangan sahifa ---
app.get('/dashboard.html', requireAuth, (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'dashboard.html'));
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Server http://localhost:${PORT} da ishlayapti`);
});
