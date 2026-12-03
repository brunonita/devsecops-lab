// Cada par de testes: o ataque FUNCIONA em /vuln e FALHA em /safe.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { MongoClient } from 'mongodb';
import { createApp, seed } from '../src/app.js';

let client, db, server, base;

before(async () => {
  client = new MongoClient(process.env.MONGO_URL);
  await client.connect();
  db = client.db('bank');
  await seed(db);
  await new Promise((resolve) => { server = createApp(db).listen(0, '127.0.0.1', resolve); });
  base = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
  await new Promise((resolve) => server.close(resolve));
  await client.close();
});

const call = (method, path, body, token) =>
  fetch(base + path, {
    method,
    headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });

const loginAlice = async () => (await (await call('POST', '/safe/login', { username: 'alice', password: 'alice-pass' })).json()).token;
const roleOf = async (token) => (await (await call('GET', '/me', undefined, token)).json()).role;

// ---------- V1/F1: NoSQL operator injection ----------
const injection = { username: 'admin', password: { $ne: null } };

test('NoSQL injection: /vuln entra como admin sem senha', async () => {
  const res = await call('POST', '/vuln/login', injection);
  assert.equal(res.status, 200);
  assert.equal((await res.json()).role, 'admin');
});

test('NoSQL injection: /safe rejeita operador no lugar da senha', async () => {
  const res = await call('POST', '/safe/login', injection);
  assert.equal(res.status, 400);
});

// ---------- V2/F2: regex do usuário + exposição de dados ----------
test('Regex injection: /vuln lista todos os usuários com senha', async () => {
  const res = await call('POST', '/vuln/users/search', { q: '.*' });
  const found = await res.json();
  assert.equal(found.length, 3);
  assert.ok(found.every((u) => 'password' in u), 'a resposta expõe o campo password');
});

test('Regex injection: /safe trata como texto e devolve só o nome', async () => {
  assert.deepEqual(await (await call('POST', '/safe/users/search', { q: '.*.*' })).json(), []);
  assert.deepEqual(await (await call('POST', '/safe/users/search', { q: 'ali' })).json(), [{ username: 'alice' }]);
});

// ---------- V3/F3: mass assignment ----------
test('Mass assignment: /vuln deixa o cliente virar admin', async () => {
  const token = await loginAlice();
  await call('PATCH', '/vuln/profile', { displayName: 'Alice', role: 'admin' }, token);
  assert.equal(await roleOf(token), 'admin');
  await db.collection('users').updateOne({ username: 'alice' }, { $set: { role: 'customer' } }); // desfaz
});

test('Mass assignment: /safe ignora campos fora da allowlist', async () => {
  const token = await loginAlice();
  const res = await call('PATCH', '/safe/profile', { displayName: 'Alice', role: 'admin' }, token);
  assert.equal(res.status, 204);
  assert.equal(await roleOf(token), 'customer');
});

// ---------- Menor privilégio no banco ----------
test('Usuário da aplicação tem menor privilégio no MongoDB', async () => {
  // listDatabases é permitido a qualquer usuário autenticado (MongoDB 4.0.5+), mas só lista o que ele pode acessar.
  const { databases } = await db.admin().command({ listDatabases: 1, nameOnly: true });
  assert.deepEqual(databases.map((d) => d.name), ['bank']);
  // Não cria usuários nem lê o banco admin.
  await assert.rejects(client.db('admin').command({ createUser: 'intruso', pwd: 'x', roles: ['root'] }), /not authorized|Unauthorized/i);
  await assert.rejects(client.db('admin').collection('system.users').findOne({}), /not authorized|Unauthorized/i);
});
