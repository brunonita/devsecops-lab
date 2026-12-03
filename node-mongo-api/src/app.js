// API de laboratório: cada falha existe em /vuln e está corrigida em /safe.
// Os testes em test/ provam que o ataque funciona em /vuln e falha em /safe.
import express from 'express';
import { randomBytes, scryptSync, timingSafeEqual } from 'node:crypto';

export function hashPassword(password) {
  const salt = randomBytes(16);
  return `${salt.toString('hex')}:${scryptSync(password, salt, 32).toString('hex')}`;
}

function verifyPassword(password, stored) {
  const [saltHex, hashHex] = stored.split(':');
  const expected = Buffer.from(hashHex, 'hex');
  const actual = scryptSync(password, Buffer.from(saltHex, 'hex'), expected.length);
  return timingSafeEqual(actual, expected);
}

const escapeRegex = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

export async function seed(db) {
  for (const c of ['users', 'sessions']) await db.collection(c).deleteMany({});
  const people = [
    { username: 'alice', password: 'alice-pass', role: 'customer' },
    { username: 'bob', password: 'bob-pass', role: 'customer' },
    { username: 'admin', password: randomBytes(16).toString('hex'), role: 'admin' }, // senha desconhecida
  ];
  await db.collection('users').insertMany(
    people.map((p) => ({
      username: p.username,
      email: `${p.username}@bank.local`,
      role: p.role,
      password: p.password, // LABORATÓRIO: texto puro só para a rota /vuln (também é uma falha)
      passwordHash: hashPassword(p.password), // usado pela rota /safe
    })),
  );
}

export function createApp(db) {
  const app = express();
  app.use(express.json({ limit: '10kb' }));
  const users = db.collection('users');
  const sessions = db.collection('sessions');

  async function newSession(userId) {
    const token = randomBytes(32).toString('hex');
    await sessions.insertOne({ token, userId, createdAt: new Date() });
    return token;
  }

  async function auth(req, res, next) {
    const token = (req.headers.authorization ?? '').replace(/^Bearer /, '');
    if (!token) return res.sendStatus(401);
    const s = await sessions.findOne({ token });
    if (!s) return res.sendStatus(401);
    req.userId = s.userId;
    next();
  }

  app.get('/me', auth, async (req, res) => {
    const u = await users.findOne({ _id: req.userId }, { projection: { _id: 0, username: 1, role: 1, displayName: 1 } });
    res.json(u);
  });

  // ===================== VULNERÁVEL =====================
  const vuln = express.Router();

  // V1 – NoSQL operator injection: o corpo JSON vai direto para o filtro.
  // {"username":"admin","password":{"$ne":null}} vira "senha diferente de nulo".
  vuln.post('/login', async (req, res) => {
    const { username, password } = req.body;
    const user = await users.findOne({ username, password });
    if (!user) return res.sendStatus(401);
    res.json({ token: await newSession(user._id), role: user.role });
  });

  // V2 – Regex vinda do usuário ($regex) + exposição excessiva de dados (OWASP API3).
  vuln.post('/users/search', async (req, res) => {
    const found = await users.find({ username: { $regex: req.body.q } }).toArray();
    res.json(found);
  });

  // V3 – Mass assignment: o corpo inteiro vai para o $set.
  vuln.patch('/profile', auth, async (req, res) => {
    await users.updateOne({ _id: req.userId }, { $set: req.body });
    res.sendStatus(204);
  });

  // ===================== CORRIGIDO =====================
  const safe = express.Router();

  // F1 – Só aceita string; busca pelo usuário e compara o hash (scrypt) no código.
  safe.post('/login', async (req, res) => {
    const { username, password } = req.body ?? {};
    if (typeof username !== 'string' || typeof password !== 'string') return res.sendStatus(400);
    const user = await users.findOne({ username });
    if (!user || !verifyPassword(password, user.passwordHash)) return res.sendStatus(401);
    res.json({ token: await newSession(user._id), role: user.role });
  });

  // F2 – Texto literal (regex escapada), ancorado no início, mínimo de 3 caracteres,
  // limite de resultados e projeção só do campo público.
  safe.post('/users/search', async (req, res) => {
    const { q } = req.body ?? {};
    if (typeof q !== 'string' || q.length < 3 || q.length > 50) return res.sendStatus(400);
    const found = await users
      .find({ username: { $regex: `^${escapeRegex(q)}` } }, { projection: { _id: 0, username: 1 } })
      .limit(10)
      .toArray();
    res.json(found);
  });

  // F3 – Allowlist: só displayName, string, com tamanho máximo.
  safe.patch('/profile', auth, async (req, res) => {
    const { displayName } = req.body ?? {};
    if (typeof displayName !== 'string' || displayName.length > 50) return res.sendStatus(400);
    await users.updateOne({ _id: req.userId }, { $set: { displayName } });
    res.sendStatus(204);
  });

  app.use('/vuln', vuln);
  app.use('/safe', safe);
  return app;
}
