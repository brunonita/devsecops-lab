# API Node.js + Express + MongoDB: vulnerável × corrigida

Cada falha existe em `/vuln` e está corrigida em `/safe`. Os testes (`node --test`) rodam no pipeline contra um **MongoDB 8 com autenticação ligada**, com a aplicação conectando por um usuário de **menor privilégio** (`readWrite` só no banco `bank`).

| # | Falha | Código vulnerável | Correção | Teste |
|---|---|---|---|---|
| 1 | NoSQL operator injection (A03) | `users.findOne({ username, password })` com o corpo JSON cru | Exigir `string`, buscar só pelo usuário e comparar o hash scrypt com `timingSafeEqual` | `{"password": {"$ne": null}}` entra como admin em `/vuln`; `400` em `/safe` |
| 2 | Regex do usuário + exposição excessiva de dados (API3) | `{ username: { $regex: req.body.q } }` e devolve o documento inteiro | Regex escapada e ancorada, mínimo de 3 caracteres, `limit(10)`, projeção só de `username` | `.*` lista todos com senha em `/vuln`; vazio em `/safe` |
| 3 | Mass assignment (API3) | `$set: req.body` | Allowlist: só `displayName` (string, até 50) | `"role":"admin"` promove em `/vuln`; ignorado em `/safe` |
| 4 | Menor privilégio no banco | — | Usuário de aplicação só com `readWrite` em `bank` | Só enxerga o banco `bank`; `createUser` e leitura de `admin.system.users` são negados. (Atenção: `listDatabases` **não** é negado no MongoDB 4.0.5+, ele só filtra os bancos autorizados. Meu primeiro teste assumiu o contrário e falhou.) |

## SAST × teste de segurança
Com as regras públicas `p/javascript` e `p/nodejs`, o Semgrep encontrou **0 das 3 falhas** desta API. Igual ao laboratório .NET: injeção por operador, mass assignment e exposição de dados dependem do **formato do dado** e da **regra de negócio**. Quem segura a regressão aqui é o teste automatizado no CI.

## Outras decisões
- **Senha:** `/vuln` compara texto puro (também é uma falha, de propósito). `/safe` usa **scrypt com salt** e comparação em tempo constante.
- **Corpo limitado** a 10 KB (`express.json({ limit })`).
- **Hardening do MongoDB que vale para produção:** autenticação ligada, `bindIp` restrito, TLS, usuário por aplicação, JavaScript no servidor desligado (`$where`), criptografia de campo (CSFLE/Queryable Encryption) para dado sensível e, no Atlas, IP access list.
