using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.IdentityModel.Tokens;
using Xunit;

// Cada par de testes: o ataque FUNCIONA em /vuln e FALHA em /safe.
public class SecurityTests(WebApplicationFactory<Program> factory) : IClassFixture<WebApplicationFactory<Program>>
{
    private readonly HttpClient _client = factory.CreateClient();

    private record TokenResponse(string Token);
    private record AccountResponse(int Id, int OwnerId, decimal Balance);
    private record MeResponse(string? Sub, string? Role);
    private record RegisterResponse(int Id, string Role);

    private async Task<string> LoginAsAliceAsync()
    {
        var res = await _client.PostAsJsonAsync("/safe/login", new { email = "alice@bank.local", password = "alice-pass" });
        res.EnsureSuccessStatusCode();
        return (await res.Content.ReadFromJsonAsync<TokenResponse>())!.Token;
    }

    private HttpRequestMessage Get(string url, string token)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, url);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return req;
    }

    private static string RoleOf(string token) =>
        new JwtSecurityTokenHandler().ReadJwtToken(token).Claims.First(c => c.Type == "role").Value;

    // ---------- V1/F1: SQL injection ----------
    private static readonly object SqliPayload = new { email = "' OR role = 'admin' --", password = "qualquer" };

    [Fact]
    public async Task SqlInjection_Vuln_LoginComoAdminSemSenha()
    {
        var res = await _client.PostAsJsonAsync("/vuln/login", SqliPayload);
        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
        var token = (await res.Content.ReadFromJsonAsync<TokenResponse>())!.Token;
        Assert.Equal("admin", RoleOf(token));
    }

    [Fact]
    public async Task SqlInjection_Safe_Rejeitado()
    {
        var res = await _client.PostAsJsonAsync("/safe/login", SqliPayload);
        Assert.Equal(HttpStatusCode.Unauthorized, res.StatusCode);
    }

    // ---------- V2/F2: BOLA ----------
    [Fact]
    public async Task Bola_Vuln_AliceLeContaDoBob()
    {
        var token = await LoginAsAliceAsync();
        var res = await _client.SendAsync(Get("/vuln/accounts/2", token));
        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
        var acc = await res.Content.ReadFromJsonAsync<AccountResponse>();
        Assert.Equal(250000m, acc!.Balance);
    }

    [Fact]
    public async Task Bola_Safe_AliceSoVeAPropriaConta()
    {
        var token = await LoginAsAliceAsync();
        Assert.Equal(HttpStatusCode.NotFound, (await _client.SendAsync(Get("/safe/accounts/2", token))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await _client.SendAsync(Get("/safe/accounts/1", token))).StatusCode);
    }

    // ---------- V3/F3: JWT sem validação ----------
    private static string ForgeAdminToken()
    {
        // Atacante assina com uma chave que ele mesmo inventou.
        var attackerKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes("chave-do-atacante-com-mais-de-32-caracteres!"));
        var token = new JwtSecurityToken("bank-api", "bank-clients",
            [new Claim(JwtRegisteredClaimNames.Sub, "3"), new Claim("role", "admin")],
            expires: DateTime.UtcNow.AddMinutes(5),
            signingCredentials: new SigningCredentials(attackerKey, SecurityAlgorithms.HmacSha256));
        return new JwtSecurityTokenHandler().WriteToken(token);
    }

    [Fact]
    public async Task Jwt_Vuln_TokenForjadoAceito()
    {
        var res = await _client.SendAsync(Get("/vuln/me", ForgeAdminToken()));
        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
        Assert.Equal("admin", (await res.Content.ReadFromJsonAsync<MeResponse>())!.Role);
    }

    [Fact]
    public async Task Jwt_Safe_TokenForjadoRejeitado()
    {
        var res = await _client.SendAsync(Get("/safe/me", ForgeAdminToken()));
        Assert.Equal(HttpStatusCode.Unauthorized, res.StatusCode);
    }

    // ---------- V4/F4: overposting ----------
    [Fact]
    public async Task Overposting_Vuln_ClienteViraAdmin()
    {
        var res = await _client.PostAsJsonAsync("/vuln/register",
            new { email = $"{Guid.NewGuid()}@x.local", password = "p", role = "admin" });
        Assert.Equal("admin", (await res.Content.ReadFromJsonAsync<RegisterResponse>())!.Role);
    }

    [Fact]
    public async Task Overposting_Safe_PapelIgnorado()
    {
        var res = await _client.PostAsJsonAsync("/safe/register",
            new { email = $"{Guid.NewGuid()}@x.local", password = "p", role = "admin" });
        Assert.Equal("customer", (await res.Content.ReadFromJsonAsync<RegisterResponse>())!.Role);
    }
}
