// API bancária de laboratório: cada vulnerabilidade existe em /vuln e está corrigida em /safe.
// Os testes em tests/BankApi.Tests provam que o ataque funciona em /vuln e falha em /safe.
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;
using Npgsql;

var builder = WebApplication.CreateBuilder(args);

// Segredos vêm do ambiente (no CI: chave aleatória por execução). Nada de chave no código.
var connString = builder.Configuration.GetConnectionString("Bank")
    ?? throw new InvalidOperationException("ConnectionStrings:Bank não configurada");
var jwtKey = builder.Configuration["Jwt:Key"];
if (string.IsNullOrWhiteSpace(jwtKey) || jwtKey.Length < 32)
    throw new InvalidOperationException("Jwt:Key ausente ou curta (mínimo 32 caracteres)");

var signingKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwtKey));
const string Issuer = "bank-api";
const string Audience = "bank-clients";

builder.Services.AddSingleton(NpgsqlDataSource.Create(connString));
builder.Services
    .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(o =>
    {
        o.MapInboundClaims = false;
        o.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = Issuer,
            ValidateAudience = true,
            ValidAudience = Audience,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = signingKey,
            ValidAlgorithms = [SecurityAlgorithms.HmacSha256], // fixa o algoritmo (contra alg:none / confusion)
            ClockSkew = TimeSpan.FromSeconds(30),
        };
    });
builder.Services.AddAuthorization();

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();

await Db.InitAsync(app.Services.GetRequiredService<NpgsqlDataSource>());

string IssueToken(int userId, string role)
{
    var token = new JwtSecurityToken(
        issuer: Issuer,
        audience: Audience,
        claims: [new Claim(JwtRegisteredClaimNames.Sub, userId.ToString()), new Claim("role", role)],
        expires: DateTime.UtcNow.AddMinutes(15),
        signingCredentials: new SigningCredentials(signingKey, SecurityAlgorithms.HmacSha256));
    return new JwtSecurityTokenHandler().WriteToken(token);
}

// ===================== VULNERÁVEL =====================
var vuln = app.MapGroup("/vuln");

// V1 – SQL injection (CWE-89): entrada concatenada na query.
vuln.MapPost("/login", async (LoginRequest req, NpgsqlDataSource db) =>
{
    var sql = $"SELECT id, role FROM users WHERE email = '{req.Email}' AND password_hash = '{Crypto.Hash(req.Password)}'";
    await using var cmd = db.CreateCommand(sql);
    await using var r = await cmd.ExecuteReaderAsync();
    if (!await r.ReadAsync()) return Results.Unauthorized();
    return Results.Ok(new { token = IssueToken(r.GetInt32(0), r.GetString(1)) });
});

// V2 – BOLA/IDOR (OWASP API1): autenticado, mas não verifica se a conta é do usuário.
vuln.MapGet("/accounts/{id:int}", async (int id, NpgsqlDataSource db) =>
{
    await using var cmd = db.CreateCommand("SELECT id, owner_id, balance FROM accounts WHERE id = $1");
    cmd.Parameters.AddWithValue(id);
    await using var r = await cmd.ExecuteReaderAsync();
    if (!await r.ReadAsync()) return Results.NotFound();
    return Results.Ok(new { id = r.GetInt32(0), ownerId = r.GetInt32(1), balance = r.GetDecimal(2) });
}).RequireAuthorization();

// V3 – JWT lido sem validar assinatura, emissor, audiência e validade (OWASP API2).
vuln.MapGet("/me", (HttpRequest req) =>
{
    var raw = req.Headers.Authorization.ToString().Replace("Bearer ", "");
    var jwt = new JwtSecurityTokenHandler().ReadJwtToken(raw); // só decodifica!
    return Results.Ok(new { sub = jwt.Subject, role = jwt.Claims.FirstOrDefault(c => c.Type == "role")?.Value });
});

// V4 – Overposting/mass assignment (OWASP API3): o cliente consegue definir o próprio papel.
vuln.MapPost("/register", async (UserEntity u, NpgsqlDataSource db) =>
{
    var role = u.Role ?? "customer";
    await using var cmd = db.CreateCommand("INSERT INTO users (email, password_hash, role) VALUES ($1, $2, $3) RETURNING id");
    cmd.Parameters.AddWithValue(u.Email);
    cmd.Parameters.AddWithValue(Crypto.Hash(u.Password));
    cmd.Parameters.AddWithValue(role);
    var id = (int)(await cmd.ExecuteScalarAsync())!;
    return Results.Ok(new { id, role });
});

// ===================== CORRIGIDO =====================
var safe = app.MapGroup("/safe");

// F1 – Query parametrizada.
safe.MapPost("/login", async (LoginRequest req, NpgsqlDataSource db) =>
{
    await using var cmd = db.CreateCommand("SELECT id, role FROM users WHERE email = $1 AND password_hash = $2");
    cmd.Parameters.AddWithValue(req.Email);
    cmd.Parameters.AddWithValue(Crypto.Hash(req.Password));
    await using var r = await cmd.ExecuteReaderAsync();
    if (!await r.ReadAsync()) return Results.Unauthorized();
    return Results.Ok(new { token = IssueToken(r.GetInt32(0), r.GetString(1)) });
});

// F2 – Autorização por objeto: a conta precisa ser do dono do token. 404 para não confirmar que existe.
safe.MapGet("/accounts/{id:int}", async (int id, ClaimsPrincipal user, NpgsqlDataSource db) =>
{
    if (!int.TryParse(user.FindFirstValue(JwtRegisteredClaimNames.Sub), out var userId)) return Results.Unauthorized();
    await using var cmd = db.CreateCommand("SELECT id, owner_id, balance FROM accounts WHERE id = $1 AND owner_id = $2");
    cmd.Parameters.AddWithValue(id);
    cmd.Parameters.AddWithValue(userId);
    await using var r = await cmd.ExecuteReaderAsync();
    if (!await r.ReadAsync()) return Results.NotFound();
    return Results.Ok(new { id = r.GetInt32(0), ownerId = r.GetInt32(1), balance = r.GetDecimal(2) });
}).RequireAuthorization();

// F3 – Identidade só a partir de token validado pelo middleware JwtBearer.
safe.MapGet("/me", (ClaimsPrincipal user) =>
    Results.Ok(new { sub = user.FindFirstValue(JwtRegisteredClaimNames.Sub), role = user.FindFirstValue("role") }))
    .RequireAuthorization();

// F4 – DTO só com os campos permitidos; papel definido pelo servidor.
safe.MapPost("/register", async (RegisterRequest req, NpgsqlDataSource db) =>
{
    await using var cmd = db.CreateCommand("INSERT INTO users (email, password_hash, role) VALUES ($1, $2, 'customer') RETURNING id");
    cmd.Parameters.AddWithValue(req.Email);
    cmd.Parameters.AddWithValue(Crypto.Hash(req.Password));
    var id = (int)(await cmd.ExecuteScalarAsync())!;
    return Results.Ok(new { id, role = "customer" });
});

app.Run();

public record LoginRequest(string Email, string Password);
public record RegisterRequest(string Email, string Password);

public class UserEntity
{
    public string Email { get; set; } = "";
    public string Password { get; set; } = "";
    public string? Role { get; set; }
}

static class Crypto
{
    // Laboratório: SHA-256 simples para focar nas falhas acima.
    // Em produção: PasswordHasher do ASP.NET Identity (PBKDF2) ou Argon2, com salt por usuário.
    public static string Hash(string value) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value))).ToLowerInvariant();
}

static class Db
{
    // Laboratório: recria o banco a cada subida.
    public static async Task InitAsync(NpgsqlDataSource db)
    {
        await using (var ddl = db.CreateCommand("""
            DROP TABLE IF EXISTS accounts;
            DROP TABLE IF EXISTS users;
            CREATE TABLE users (id SERIAL PRIMARY KEY, email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, role TEXT NOT NULL);
            CREATE TABLE accounts (id SERIAL PRIMARY KEY, owner_id INT NOT NULL REFERENCES users(id), balance NUMERIC NOT NULL);
            """))
        {
            await ddl.ExecuteNonQueryAsync();
        }

        (string Email, string Password, string Role)[] users =
        [
            ("alice@bank.local", "alice-pass", "customer"), // id 1
            ("bob@bank.local", "bob-pass", "customer"),     // id 2
            ("admin@bank.local", Guid.NewGuid().ToString(), "admin"), // id 3, senha desconhecida
        ];
        foreach (var u in users)
        {
            await using var cmd = db.CreateCommand("INSERT INTO users (email, password_hash, role) VALUES ($1, $2, $3)");
            cmd.Parameters.AddWithValue(u.Email);
            cmd.Parameters.AddWithValue(Crypto.Hash(u.Password));
            cmd.Parameters.AddWithValue(u.Role);
            await cmd.ExecuteNonQueryAsync();
        }

        await using var acc = db.CreateCommand("INSERT INTO accounts (owner_id, balance) VALUES (1, 1000.00), (2, 250000.00)");
        await acc.ExecuteNonQueryAsync();
    }
}

public partial class Program { }
