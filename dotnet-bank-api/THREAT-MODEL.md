# Threat model da API bancária (STRIDE)

**Escopo:** rotas `/safe` da [API](src/BankApi/Program.cs). As rotas `/vuln` são vulneráveis de propósito.
**O que proteger:** saldo, pagamentos, credenciais e a decisão de aprovar.

```mermaid
flowchart LR
  C[Cliente] -->|JWT| API
  A[Aprovador] -->|JWT| API
  subgraph Rede interna
    API[API ASP.NET Core] -->|SQL parametrizado| DB[(PostgreSQL)]
  end
```

**Fronteiras de confiança:** internet → API (toda entrada é hostil) e API → banco.

| STRIDE | Ameaça | Controle atual | Situação |
|---|---|---|---|
| **S**poofing | Token forjado ou com algoritmo trocado | Assinatura, `iss`, `aud`, validade e algoritmo fixo | Testado |
| **S**poofing | Força bruta no login | Nenhum | **Aberto:** rate limit e MFA |
| **T**ampering | SQL injection | Queries parametrizadas | Testado |
| **T**ampering | Cliente define o próprio papel no cadastro | DTO sem o campo `role` | Testado |
| **R**epudiation | Aprovador nega que aprovou | `approved_by` gravado e recusa registrada em log | **Parcial:** falta trilha imutável fora do banco |
| **I**nformation disclosure | Ler a conta de outro cliente (BOLA) | Filtro pelo dono e resposta `404` | Testado |
| **I**nformation disclosure | Vazamento da tabela de usuários | SHA-256 sem salt | **Aberto:** PBKDF2 ou Argon2 |
| **D**enial of service | Excesso de requisições | Nenhum | **Aberto:** rate limit e WAF |
| **E**levation of privilege | Cliente aprova pagamento | RBAC | Testado |
| **E**levation of privilege | Aprovador aprova o que criou | Segregação de funções | Testado |
| **E**levation of privilege | Aprovador passa da alçada | ABAC (valor × alçada) | Testado |
| **E**levation of privilege | API comprometida usa o banco como superusuário | Nenhum (o laboratório usa `postgres`) | **Aberto:** usuário com menor privilégio |

## Prioridade do que está aberto
1. Hash de senha e rate limit no login: juntos, facilitam a tomada de conta.
2. Usuário de banco com menor privilégio: limita o estrago se a API cair.
3. Trilha de auditoria imutável: necessária para investigar fraude.
