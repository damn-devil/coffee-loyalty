const express = require('express');
const QRCode = require('qrcode');
const initSqlJs = require('sql.js');
const fs = require('fs');
const path = require('path');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const csrf = require('csurf');
const cookieParser = require('cookie-parser');
const session = require('express-session');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;
const DB_FILE = path.join(__dirname, 'loyalty.db');

// ==================== НАСТРОЙКИ АДМИНА (БАРИСТА) ====================
const ADMIN_USER = process.env.ADMIN_USER || 'admin';
const ADMIN_PASS_HASH = process.env.ADMIN_PASS_HASH || crypto.createHash('sha256').update('admin123').digest('hex');
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');

// ==================== БЕЗОПАСНОСТЬ ====================
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", 'https://unpkg.com'],
      imgSrc: ["'self'", 'data:'],
      styleSrc: ["'self'"],
      connectSrc: ["'self'"],
    },
  },
  crossOriginEmbedderPolicy: false,
}));

app.use(cookieParser());
app.use(express.json({ limit: '10kb' }));

app.use(session({
  name: 'cafe_sid',
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'lax',
    maxAge: 8 * 60 * 60 * 1000,
  },
}));

// ==================== БАЗА ДАННЫХ (sql.js) ====================
let db = null;

async function initDatabase() {
  const SQL = await initSqlJs({
    locateFile: (file) => `https://unpkg.com/sql.js@${require('sql.js/package.json').version}/dist/${file}`,
  });

  let existingDb = null;
  if (fs.existsSync(DB_FILE)) {
    const fileBuffer = fs.readFileSync(DB_FILE);
    existingDb = new SQL.Database(fileBuffer);
  } else {
    existingDb = new SQL.Database();
  }

  existingDb.run(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      phone TEXT UNIQUE,
      qr_token TEXT UNIQUE NOT NULL,
      stamps INTEGER DEFAULT 0,
      free_coffees INTEGER DEFAULT 0,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS scans (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      free_coffee INTEGER DEFAULT 0,
      scanned_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (user_id) REFERENCES users(id)
    );
  `);

  // Сохраняем базу при изменении (обёртка над run)
  const origRun = existingDb.run.bind(existingDb);
  existingDb.run = function (sql, params) {
    const result = origRun(sql, params);
    saveDb();
    return result;
  };

  db = existingDb;
  console.log('База данных инициализирована:', DB_FILE);
}

function saveDb() {
  if (!db) return;
  const data = db.export();
  fs.writeFileSync(DB_FILE, data);
}

function dbAll(sql, params = []) {
  const stmt = db.prepare(sql);
  const result = stmt.getObject(params);
  stmt.free();
  return result;
}

function dbGet(sql, params = []) {
  const rows = dbAll(sql, params);
  return rows.length > 0 ? rows[0] : null;
}

function dbRun(sql, params = []) {
  const stmt = db.prepare(sql);
  const result = stmt.run(params);
  stmt.free();
  saveDb();
  return result;
}

// ==================== РАТЕ-ЛИМИТИНГ ====================
const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Слишком много запросов. Попробуйте позже.' },
});

const registerLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Превышен лимит регистраций с этого IP.' },
});

const scanLimiter = rateLimit({
  windowMs: 1 * 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Слишком много сканирований. Подождите.' },
});

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Слишком много попыток входа. Попробуйте позже.' },
});

app.use('/api/', apiLimiter);

// ==================== CSRF ====================
const csrfProtection = csrf({ cookie: true });

app.get('/api/csrf-token', (req, res) => {
  res.json({ csrfToken: req.csrfToken() });
});

// ==================== МИДЛВЕЙР АУТЕНТИФИКАЦИИ БАРИСТЫ ====================
function requireAuth(req, res, next) {
  if (req.session && req.session.isAuthenticated) {
    return next();
  }
  if (req.path.startsWith('/api/')) {
    return res.status(401).json({ error: 'Требуется вход баристы' });
  }
  res.redirect('/login');
}

function hashPassword(password) {
  return crypto.createHash('sha256').update(password).digest('hex');
}

// ==================== ВАЛИДАЦИЯ ====================
function sanitizeName(name) {
  if (typeof name !== 'string') return null;
  const trimmed = name.trim();
  if (!trimmed || trimmed.length < 1 || trimmed.length > 50) return null;
  if (!/^[\p{L}\p{N}\s\-_]+$/u.test(trimmed)) return null;
  return trimmed;
}

function sanitizePhone(phone) {
  if (!phone) return null;
  const trimmed = phone.trim();
  if (!trimmed) return null;
  if (!/^[\d\s\+\(\)-]{3,20}$/.test(trimmed)) return null;
  return trimmed;
}

function validateToken(token) {
  if (typeof token !== 'string') return null;
  if (!/^[0-9a-f]{32}$/.test(token)) return null;
  return token;
}

// ==================== СТАТИКА ====================
app.use(express.static(path.join(__dirname, 'public')));

// ==================== СТРАНИЦЫ ====================
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.get('/login', (req, res) => {
  if (req.session && req.session.isAuthenticated) {
    return res.redirect('/scanner');
  }
  res.sendFile(path.join(__dirname, 'public', 'login.html'));
});

app.get('/scanner', requireAuth, (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'scanner.html'));
});

// ==================== API АУТЕНТИФИКАЦИИ ====================
app.post('/api/login', authLimiter, csrfProtection, (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res.status(400).json({ error: 'Введите логин и пароль' });
  }

  if (username === ADMIN_USER && hashPassword(password) === ADMIN_PASS_HASH) {
    req.session.isAuthenticated = true;
    req.session.adminUser = username;
    req.session.loginAt = Date.now();
    return res.json({ success: true, redirect: '/scanner' });
  }

  return res.status(401).json({ error: 'Неверный логин или пароль' });
});

app.post('/api/logout', csrfProtection, (req, res) => {
  req.session.destroy((err) => {
    if (err) {
      return res.status(500).json({ error: 'Не удалось выйти' });
    }
    res.clearCookie('cafe_sid');
    res.json({ success: true, redirect: '/login' });
  });
});

app.get('/api/me', (req, res) => {
  if (req.session && req.session.isAuthenticated) {
    return res.json({ authenticated: true, user: req.session.adminUser });
  }
  res.json({ authenticated: false });
});

// ==================== API КЛИЕНТОВ ====================
app.post('/api/register', registerLimiter, csrfProtection, (req, res) => {
  try {
    const name = sanitizeName(req.body.name);
    const phone = sanitizePhone(req.body.phone);

    if (!name) {
      return res.status(400).json({ error: 'Имя обязательно и должно быть корректным' });
    }

    const qr_token = crypto.randomBytes(16).toString('hex');

    const result = dbRun(
      'INSERT INTO users (name, phone, qr_token) VALUES (?, ?, ?)',
      [name, phone || null, qr_token]
    );

    res.json({
      id: result.lastInsertRowid,
      name,
      phone: phone || null,
      qr_token,
      qr_url: `/api/qr/${qr_token}`,
      stamps: 0,
      free_coffees: 0,
    });
  } catch (err) {
    if (err.message && err.message.includes('UNIQUE')) {
      return res.status(400).json({ error: 'Клиент с таким телефоном уже зарегистрирован' });
    }
    console.error('Ошибка регистрации:', err.message);
    res.status(500).json({ error: 'Внутренняя ошибка сервера' });
  }
});

app.get('/api/qr/:token', async (req, res) => {
  const token = validateToken(req.params.token);
  if (!token) {
    return res.status(400).json({ error: 'Неверный формат токена' });
  }

  try {
    const user = dbGet('SELECT * FROM users WHERE qr_token = ?', [token]);
    if (!user) {
      return res.status(404).json({ error: 'Пользователь не найден' });
    }

    const qrData = JSON.stringify({
      token: user.qr_token,
      name: user.name,
      id: user.id,
    });

    const qrImage = await QRCode.toDataURL(qrData, {
      width: 400,
      margin: 2,
      color: {
        dark: '#2c3e50',
        light: '#ffffff',
      },
    });

    res.json({ qr_data: qrData, qr_image: qrImage, user });
  } catch (err) {
    console.error('Ошибка QR:', err.message);
    res.status(500).json({ error: 'Внутренняя ошибка сервера' });
  }
});

app.get('/api/card/:token', (req, res) => {
  const token = validateToken(req.params.token);
  if (!token) {
    return res.status(400).json({ error: 'Неверный формат токена' });
  }

  try {
    const user = dbGet('SELECT * FROM users WHERE qr_token = ?', [token]);
    if (!user) {
      return res.status(404).json({ error: 'Пользователь не найден' });
    }

    const stampsNeeded = 6;
    const hasFreeCoffee = user.stamps >= stampsNeeded;

    res.json({
      id: user.id,
      name: user.name,
      stamps: user.stamps,
      free_coffees: user.free_coffees,
      stamps_needed: stampsNeeded,
      has_free_coffee: hasFreeCoffee,
      progress: Math.min(user.stamps, stampsNeeded),
    });
  } catch (err) {
    console.error('Ошибка карты:', err.message);
    res.status(500).json({ error: 'Внутренняя ошибка сервера' });
  }
});

app.post('/api/scan', requireAuth, scanLimiter, csrfProtection, (req, res) => {
  try {
    const token = validateToken(req.body.token);
    if (!token) {
      return res.status(400).json({ error: 'Неверный формат токена' });
    }

    const user = dbGet('SELECT * FROM users WHERE qr_token = ?', [token]);
    if (!user) {
      return res.status(404).json({ error: 'Пользователь не найден' });
    }

    const stampsNeeded = 6;
    let free = false;
    let newStamps = user.stamps;
    let newFreeCoffees = user.free_coffees;
    let message = '';

    if (user.stamps >= stampsNeeded) {
      newStamps = 0;
      newFreeCoffees = newFreeCoffees + 1;
      free = true;
      message = 'Бесплатный кофе! Печати обнулены.';
    } else {
      newStamps = user.stamps + 1;
      free = false;
      message = 'Печать добавлена!';
      if (newStamps >= stampsNeeded) {
        message = 'Печать добавлена! Следующий кофе будет бесплатным.';
      }
    }

    dbRun(
      'UPDATE users SET stamps = ?, free_coffees = ? WHERE id = ?',
      [newStamps, newFreeCoffees, user.id]
    );

    dbRun(
      'INSERT INTO scans (user_id, free_coffee) VALUES (?, ?)',
      [user.id, free ? 1 : 0]
    );

    res.json({
      success: true,
      free,
      stamps: newStamps,
      free_coffees: newFreeCoffees,
      message,
      user: {
        id: user.id,
        name: user.name,
      },
      scanned_by: req.session.adminUser,
    });
  } catch (err) {
    console.error('Ошибка сканирования:', err.message);
    res.status(500).json({ error: 'Внутренняя ошибка сервера' });
  }
});

app.get('/api/users', requireAuth, (req, res) => {
  try {
    const users = dbAll(
      'SELECT id, name, phone, stamps, free_coffees, created_at FROM users ORDER BY created_at DESC'
    );
    res.json(users);
  } catch (err) {
    console.error('Ошибка списка пользователей:', err.message);
    res.status(500).json({ error: 'Внутренняя ошибка сервера' });
  }
});

// ==================== APPLE WALLET PASS ====================
// Генерирует pass.json структуру для Apple Wallet.
// Для работы в реальном Apple Wallet нужен Apple Developer аккаунт,
// Pass Type ID, сертификаты и подпись .pkpass файла.
app.get('/api/pass/:token', (req, res) => {
  const token = validateToken(req.params.token);
  if (!token) {
    return res.status(400).json({ error: 'Неверный формат токена' });
  }

  try {
    const user = dbGet('SELECT * FROM users WHERE qr_token = ?', [token]);
    if (!user) {
      return res.status(404).json({ error: 'Пользователь не найден' });
    }

    const stampsNeeded = 6;
    const hasFree = user.stamps >= stampsNeeded;

    // Pass JSON структура (Apple PassKit format)
    const pass = {
      passTypeIdentifier: process.env.APPLE_PASS_TYPE_ID || 'pass.com.yourcafe.loyalty',
      teamIdentifier: process.env.APPLE_TEAM_ID || 'YOUR_TEAM_ID',
      organizationName: 'Ваша Кофейня',
      serialNumber: user.qr_token,
      description: `Карта лояльности - ${user.name}`,
      barcode: {
        message: user.qr_token,
        format: 'PKBarcodeFormatQR',
        messageEncoding: 'iso-8859-1',
      },
      logoText: 'Кофейня',
      foregroundColor: 'rgb(255,255,255)',
      backgroundColor: 'rgb(111,78,55)',
      coupon: {
        primaryFields: [
          {
            key: 'stamps',
            label: 'Печатей',
            value: `${user.stamps} из ${stampsNeeded}`,
          },
          {
            key: 'name',
            label: 'Клиент',
            value: user.name,
          },
        ],
        secondaryFields: [
          {
            key: 'free',
            label: 'Бесплатных кофе',
            value: String(user.free_coffees),
          },
        ],
        backFields: [
          {
            key: 'info',
            label: 'Как работает',
            value: 'Покажите этот пас баристе. 6 печатей = 7-й кофе бесплатно.',
          },
        ],
      },
      validLocations: [
        {
          longitude: 0,
          latitude: 0,
          altitude: 0,
          relevantText: 'Покажите баристе в кофейне',
        },
      ],
      maxDistance: 5000,
      associatedStoreIdentifiers: [],
      appLaunchURL: `https://your-cafe-domain.com/card/${token}`,
      associatedAppIdentifiers: [],
      webServiceURL: process.env.APPLE_WEB_SERVICE_URL,
      authenticationToken: crypto.randomBytes(16).toString('hex'),
      userInfo: {
        userId: user.id,
        qrToken: user.qr_token,
      },
    };

    res.json({
      pass,
      note: 'Для добавления в реальный Apple Wallet нужен подписанный .pkpass файл (Apple Developer аккаунт + сертификаты). Пока используется внутренняя карта в стиле Wallet.',
    });
  } catch (err) {
    console.error('Ошибка паса:', err.message);
    res.status(500).json({ error: 'Внутренняя ошибка сервера' });
  }
});

// ==================== ЗАПУСК ====================
initDatabase().then(() => {
  app.listen(PORT, () => {
    console.log(`Сервер запущен на http://localhost:${PORT}`);
    console.log(`Клиентское приложение: http://localhost:${PORT}`);
    console.log(`Вход баристы: http://localhost:${PORT}/login`);
    console.log(`Сканер баристы: http://localhost:${PORT}/scanner (требуется логин/пароль)`);
    console.log(`Логин по умолчанию: ${ADMIN_USER} / пароль: admin123`);
    console.warn('ВНИМАНИЕ: смените пароль баристы через переменные окружения ADMIN_USER и ADMIN_PASS_HASH!');
  });
}).catch((err) => {
  console.error('Не удалось инициализировать базу данных:', err);
  process.exit(1);
});

// 404
app.use((req, res) => {
  res.status(404).json({ error: 'Маршрут не найден' });
});

// Глобальный обработчик ошибок
app.use((err, req, res, next) => {
  if (err.code === 'EBADCSRFTOKEN') {
    return res.status(403).json({ error: 'Неверный CSRF-токен. Обновите страницу.' });
  }
  console.error('Ошибка сервера:', err.message);
  res.status(500).json({ error: 'Внутренняя ошибка сервера' });
});
