# API bancária em ASP.NET Core: vulnerável × corrigida

Cada falha existe em `/vuln` e está corrigida em `/safe`. Os testes (`tests/BankApi.Tests`) rodam no pipeline contra um **PostgreSQL** real e provam que **o ataque funciona em `/vuln` e falha em `/safe`**.

| # | Falha (OWASP) | Código vulnerável | Correção | Teste |
|---|---|---|---|---|
| 1 | SQL injection (A03 / CWE-89) | `$"... WHERE email = '{req.Email}' ..."` | Parâmetros posicionais do Npgsql (`$1`, `$2`) | `' OR role = 'admin' --` loga como admin em `/vuln`; `401` em `/safe` |
| 2 | BOLA/IDOR (API1) | Busca a conta só pelo `id` | `AND owner_id = <sub do token>`, `404` se não for dono | Alice lê a conta do Bob em `/vuln`; `404` em `/safe` |
| 3 | JWT sem validação (API2) | `JwtSecurityTokenHandler.ReadJwtToken` (só decodifica) | Middleware JwtBearer validando assinatura, `iss`, `aud`, validade e **algoritmo fixo** | Token forjado com chave do atacante vira admin em `/vuln`; `401` em `/safe` |
| 4 | Overposting / mass assignment (API3) | Bind direto em `UserEntity` com `Role` | DTO `RegisterRequest` só com e-mail e senha; papel definido no servidor | `"role":"admin"` no cadastro funciona em `/vuln`; vira `customer` em `/safe` |
| 5 | Autorização por função quebrada (API5) | Qualquer usuário autenticado aprova pagamento | **RBAC** (papel `approver`), **ABAC** (valor até a alçada) e **segregação de funções** (quem cria não aprova), em um único `UPDATE` | Cliente aprova o próprio pagamento em `/vuln`; `403` em `/safe` |

Threat model (STRIDE), com o que está coberto e o que continua aberto: [THREAT-MODEL.md](THREAT-MODEL.md).

## Outras decisões
- **Segredos fora do código:** chave JWT e senha do banco vêm do ambiente; no CI a chave é gerada a cada execução (`openssl rand`). A aplicação não sobe com chave ausente ou curta.
- **Hash de senha:** SHA-256 só para manter o foco do laboratório. Em produção, `PasswordHasher` do ASP.NET Identity (PBKDF2) ou Argon2.
- **SAST tem limite:** com as regras públicas (`p/csharp`, `p/secrets`), o Semgrep encontrou **0 das 4 primeiras falhas**. Escrevi uma regra própria ([`semgrep-rules/csharp-sql-interpolation.yml`](../semgrep-rules/csharp-sql-interpolation.yml)) para pegar o SQL injection com Npgsql. BOLA, JWT só decodificado e overposting são **lógica de autorização e de modelo**: só aparecem em revisão manual e em **teste de segurança automatizado**, que é o que bloqueia regressão aqui.

## Checklist de revisão de código .NET usado
SQL concatenado (`SqlCommand`, `FromSqlRaw` com interpolação) · endpoint sem `[Authorize]`/`RequireAuthorization` · busca por id sem checar o dono · bind direto em entidade · `TokenValidationParameters` com `Validate* = false` ou sem `ValidAlgorithms` · segredo em `appsettings.json` · `BinaryFormatter` / `TypeNameHandling.All` · `UseDeveloperExceptionPage` em produção · hash de senha com MD5/SHA-1.
