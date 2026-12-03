# Triagem dos achados — execução de 03/12/2026 (Juice Shop v20.5.0)

**Volume bruto:** Semgrep 43 achados (15 ERROR, 28 WARNING) · Trivy 167 vulnerabilidades (10 críticas, 49 altas) · ZAP 8 tipos de alerta (nenhum alto, por ser varredura passiva).
Critério: confirmar no código ou na aplicação antes de classificar. Volume bruto não é risco.

## Principais achados

| # | Ferramenta | Achado | Classificação | Por quê | Correção proposta |
|---|---|---|---|---|---|
| 1 | Semgrep | SQL injection no login (`routes/login.ts:34`): e-mail interpolado em `sequelize.query` | **Verdadeiro positivo, crítico** | `' OR 1=1--` no e-mail autentica como o primeiro usuário (admin). Sem autenticação prévia | Query parametrizada (`replacements`) ou ORM (`UserModel.findOne({ where: { email } })`); comparar hash da senha fora do SQL |
| 2 | Semgrep | SQL injection na busca (`routes/search.ts:23`): `q` interpolado no `LIKE` | **Verdadeiro positivo, crítico** | Permite `UNION SELECT` e leitura da tabela de usuários (hashes) | Parametrizar com `replacements: { q: '%'+criteria+'%' }` |
| 3 | Semgrep | Chave privada JWT no código (`lib/insecurity.ts:21`, usada na linha 54) | **Verdadeiro positivo, crítico** | Quem lê o repositório forja tokens RS256 válidos de qualquer usuário | Chave no Secrets Manager/KMS, rotação imediata, invalidação dos tokens emitidos |
| 4 | Trivy | `express-jwt 0.1.3` (CVE-2020-15084) + `jsonwebtoken 0.x` (CVE-2015-9235) | **Verdadeiro positivo, crítico** | `expressJwt({ secret: publicKey })` sem `algorithms`: aceita HS256 assinado com a **chave pública** (algorithm confusion) | Atualizar as libs e fixar `algorithms: ['RS256']` na verificação |
| 5 | Semgrep | `express-sequelize-injection` em `data/static/codefixes/*` | **Falso positivo no contexto** | São fixtures dos desafios (trechos de código exibidos ao usuário), não rodam no servidor | Excluir o diretório via `.semgrepignore` |
| 6 | Semgrep | `run-shell-injection` em `.github/workflows/update-challenges-*.yml` | **Verdadeiro positivo (pipeline)** | `${{ github.event... }}` interpolado direto no `run:` permite injeção de comando no runner | Passar o valor por `env:` e referenciar `"$VAR"` |
| 7 | Semgrep | `github-actions-mutable-action-tag` (7×) | **Verdadeiro positivo (supply chain)** | Action por tag pode ser sequestrada | Fixar por SHA (como neste repositório) |
| 8 | Trivy | `lodash 2.4.2` (CVE-2019-10744, prototype pollution), `crypto-js 3.3.0` (CVE-2023-46233, PBKDF2 fraco) | Verdadeiro positivo | Dependências antigas com correção disponível | Atualizar; gate de SCA para crítico com correção disponível |
| 9 | Trivy | `marsdb 0.6.11` (GHSA-5mrr-rgp6-x4gr) sem versão corrigida | Verdadeiro positivo, **sem correção** | Biblioteca abandonada | Substituir a dependência; até lá, aceite de risco com dono e prazo |
| 10 | ZAP | CSP ausente, CORS permissivo, COOP/COEP ausentes | Verdadeiro positivo (hardening) | Varredura passiva só vê cabeçalhos; não prova exploração | `helmet` com CSP restritiva; CORS com allowlist de origens |

## Lições para um pipeline real
1. **Triagem antes de gate:** 20% dos ERROR do Semgrep eram fixtures. Bloquear sem `.semgrepignore` travaria o time com falso positivo.
2. **SAST e SCA se completam:** o JWT só fica crítico quando se junta a lib vulnerável (Trivy) com o uso sem `algorithms` (leitura do código).
3. **O pipeline também é superfície de ataque:** injeção em `run:` e actions por tag são achados de supply chain do próprio CI.
4. **Sem correção ≠ ignorar:** dependência abandonada vira aceite de risco formal com prazo de substituição.
