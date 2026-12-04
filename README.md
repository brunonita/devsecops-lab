# devsecops-lab

Laboratório de **pipeline DevSecOps** em GitHub Actions, aplicado ao [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) (Node.js/TypeScript + Angular, vulnerável de propósito).

| Etapa | Ferramenta | O que faz | Política |
|---|---|---|---|
| Segredos | Gitleaks | Varre o histórico **deste** repositório | **Bloqueia** o pipeline |
| SAST | Semgrep (OWASP Top 10, Node.js, TypeScript, secrets) | Análise estática do código do Juice Shop | Alerta + aba Security (SARIF) |
| SCA + SBOM | Trivy | Vulnerabilidades em dependências npm e pacotes do SO da imagem; SBOM CycloneDX | Alerta + aba Security (SARIF) |
| DAST | OWASP ZAP baseline | Varredura passiva da aplicação rodando no próprio job | Alerta + relatório HTML |
| Testes de segurança .NET | xUnit + PostgreSQL | [API bancária ASP.NET Core](dotnet-bank-api/): 5 falhas (SQLi, BOLA, JWT, overposting, autorização por função) provadas em `/vuln` e corrigidas em `/safe` | **Bloqueia** se a correção regredir |
| Testes de segurança Node/MongoDB | node:test + MongoDB 8 com autenticação | [API Node.js + Express + MongoDB](node-mongo-api/): NoSQL injection, regex do usuário com exposição de dados e mass assignment provados em `/vuln` e corrigidos em `/safe`; usuário de banco com menor privilégio | **Bloqueia** se a correção regredir |

## Decisões de segurança do próprio pipeline
- **Actions fixadas por SHA** de commit e imagens fixadas por versão (contra tag sequestrada / supply chain).
- **Permissões mínimas**: `contents: read` global; `security-events: write` só nos jobs que publicam SARIF.
- `persist-credentials: false` no checkout.
- **Gate progressivo**: começa alertando e só bloqueia o que é crítico e tem baixo falso-positivo (aqui, segredo vazado). Num app real, o próximo passo seria bloquear CVE crítica explorável (CISA KEV / EPSS alto) e achado SAST crítico **novo** no PR.

## Triagem dos achados
Ver [TRIAGEM.md](TRIAGEM.md): verdadeiro × falso positivo, impacto e correção proposta.

## Próximos passos
- [ ] Correções em PR no código do Juice Shop (SQL injection, NoSQL injection, autorização)
- [x] Revisão de código C#/.NET com Semgrep + leitura manual ([dotnet-bank-api](dotnet-bank-api/))
- [x] RBAC, ABAC e segregação de funções, com [threat model STRIDE](dotnet-bank-api/THREAT-MODEL.md)
- [ ] GitHub Actions assumindo role na AWS via OIDC (sem chave fixa)
