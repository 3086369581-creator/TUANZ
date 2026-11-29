const express = require('express');
const multer = require('multer');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const Database = require('better-sqlite3');
const path = require('path');
const fs = require('fs');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = 'change-this-secret-in-production';

// ---------- 数据库 ----------
const db = new Database('youtube.db');
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );
  CREATE TABLE IF NOT EXISTS videos (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    filename TEXT NOT NULL,
    channel TEXT NOT NULL,
    user_id INTEGER NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(user_id) REFERENCES users(id)
  );
`);

// ---------- 上传目录 ----------
const uploadDir = path.join(__dirname, 'uploads');
if (!fs.existsSync(uploadDir)) fs.mkdirSync(uploadDir);

const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, uploadDir),
  filename: (req, file, cb) => {
    const ext = path.extname(file.originalname);
    cb(null, Date.now() + '-' + Math.random().toString(36).slice(2, 8) + ext);
  }
});
const upload = multer({
  storage,
  limits: { fileSize: 500 * 1024 * 1024 }, // 500MB
  fileFilter: (req, file, cb) => {
    if (file.mimetype.startsWith('video/')) cb(null, true);
    else cb(new Error('只允许上传视频文件'));
  }
});

// ---------- 中间件 ----------
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));
app.use('/uploads', express.static(uploadDir));

function auth(req, res, next) {
  const header = req.headers.authorization;
  if (!header) return res.status(401).json({ error: '未登录' });
  try {
    const token = header.replace('Bearer ', '');
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: '登录已过期，请重新登录' });
  }
}

// ---------- 注册 ----------
app.post('/api/register', (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: '用户名和密码不能为空' });
  if (password.length < 4) return res.status(400).json({ error: '密码至少4位' });

  try {
    const hash = bcrypt.hashSync(password, 10);
    const info = db.prepare('INSERT INTO users (username, password) VALUES (?, ?)').run(username, hash);
    const token = jwt.sign({ id: info.lastInsertRowid, username }, JWT_SECRET, { expiresIn: '7d' });
    res.json({ token, username });
  } catch (e) {
    if (e.message.includes('UNIQUE')) return res.status(409).json({ error: '用户名已被注册' });
    res.status(500).json({ error: '注册失败' });
  }
});

// ---------- 登录 ----------
app.post('/api/login', (req, res) => {
  const { username, password } = req.body;
  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
  if (!user || !bcrypt.compareSync(password, user.password)) {
    return res.status(401).json({ error: '用户名或密码错误' });
  }
  const token = jwt.sign({ id: user.id, username: user.username }, JWT_SECRET, { expiresIn: '7d' });
  res.json({ token, username: user.username });
});

// ---------- 视频列表（所有登录用户可见） ----------
app.get('/api/videos', (req, res) => {
  const videos = db.prepare(`
    SELECT v.id, v.title, v.filename, v.channel, v.created_at, u.username
    FROM videos v JOIN users u ON v.user_id = u.id
    ORDER BY v.created_at DESC
  `).all();
  res.json(videos.map(v => ({
    id: v.id,
    title: v.title,
    channel: v.channel,
    url: '/uploads/' + v.filename,
    createdAt: v.created_at,
    uploader: v.username
  })));
});

// ---------- 上传视频（需登录） ----------
app.post('/api/videos', auth, upload.single('video'), (req, res) => {
  const { title, channel } = req.body;
  if (!title) return res.status(400).json({ error: '标题不能为空' });
  if (!req.file) return res.status(400).json({ error: '请选择视频文件' });

  const ch = channel || req.user.username;
  const info = db.prepare(
    'INSERT INTO videos (title, filename, channel, user_id) VALUES (?, ?, ?, ?)'
  ).run(title, req.file.filename, ch, req.user.id);

  res.json({ id: info.lastInsertRowid, message: '上传成功' });
});

// ---------- 删除自己的视频 ----------
app.delete('/api/videos/:id', auth, (req, res) => {
  const video = db.prepare('SELECT * FROM videos WHERE id = ?').get(req.params.id);
  if (!video) return res.status(404).json({ error: '视频不存在' });
  if (video.user_id !== req.user.id) return res.status(403).json({ error: '无权删除' });

  const filePath = path.join(uploadDir, video.filename);
  if (fs.existsSync(filePath)) fs.unlinkSync(filePath);
  db.prepare('DELETE FROM videos WHERE id = ?').run(req.params.id);
  res.json({ message: '已删除' });
});

app.listen(PORT, () => {
  console.log(`服务已启动: http://localhost:${PORT}`);
});