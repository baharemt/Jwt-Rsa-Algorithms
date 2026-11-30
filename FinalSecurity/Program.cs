
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;

var builder = WebApplication.CreateBuilder(args);

var issuer = "AccountService";
var audience = "AccountApi";
var keyId = "key-1";

using var rsa = RSA.Create();

if (File.Exists("private.pem"))
{
    rsa.ImportFromPem(
        File.ReadAllText("private.pem"));
}
else
{
    using var newRsa = RSA.Create(2048);

    var pem = newRsa.ExportPkcs8PrivateKeyPem();

    File.WriteAllText("private.pem", pem);

    rsa.ImportFromPem(pem);
}

var signingKey = new RsaSecurityKey(rsa)
{
    KeyId = keyId
};

var publicKeyBase64 = Convert.ToBase64String(
    rsa.ExportSubjectPublicKeyInfo());

builder.Services
    .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.MapInboundClaims = false;

        options.TokenValidationParameters =
            new TokenValidationParameters
            {
                ValidateIssuer = true,
                ValidIssuer = issuer,

                ValidateAudience = true,
                ValidAudience = audience,

                ValidateLifetime = true,
                ClockSkew = TimeSpan.Zero,

                ValidateIssuerSigningKey = true,

                ValidAlgorithms = new[]
                {
                    SecurityAlgorithms.RsaSha256
                }, 

                IssuerSigningKeyResolver =
                    (token, securityToken, kid, parameters) =>
                    {
                        if (kid != keyId)
                            return Array.Empty<SecurityKey>();

                        return new SecurityKey[]
                            {
                                signingKey
                            };
                    },

                NameClaimType = "sub",
                RoleClaimType = "role"
            };
    });

builder.Services.AddAuthorization(options =>
{
    options.AddPolicy("AdminOnly", policy =>
        policy.RequireRole("Admin"));
});

var app = builder.Build();

app.UseAuthentication();
app.UseAuthorization();

var users = new Dictionary<string, UserAccount>
{
    ["alice"] = new("101", "alice", "pass123", "User",
        "alice@example.com"),

    ["bob"] = new("102", "bob", "pass456", "User",
        "bob@example.com"),

    ["admin"] = new("999", "admin", "admin123", "Admin",
        "admin@example.com")
};

app.MapPost("/login", (LoginRequest request) =>
{
    if (!users.TryGetValue(request.Username, out var user)
        || user.Password != request.Password)
    {
        return Results.Unauthorized();
    }

    var claims = new[]
    {
        new Claim("sub", user.Id),
        new Claim("role", user.Role),
        new Claim(JwtRegisteredClaimNames.Jti,
            Guid.NewGuid().ToString())
    };

    var credentials = new SigningCredentials(
        signingKey,
        SecurityAlgorithms.RsaSha256);

    var token = new JwtSecurityToken(
        issuer: issuer,
        audience: audience,
        claims: claims,
        expires: DateTime.UtcNow.AddMinutes(30),
        signingCredentials: credentials);

    return Results.Ok(new
    {
        AccessToken = new JwtSecurityTokenHandler()
            .WriteToken(token)
    });
});

app.MapGet("/profiles/{id}", (
    string id,
    ClaimsPrincipal principal) =>
{
    var profile = users.Values
        .FirstOrDefault(u => u.Id == id);

    if (profile is null)
        return Results.NotFound();
    
    var userId = principal.FindFirst(JwtRegisteredClaimNames.Sub)?.Value;

    if (profile.Id != userId)
        return Results.Forbid();

    return Results.Ok(new
    {
        profile.Id,
        profile.Username,
        profile.Email
    });
})
.RequireAuthorization();

app.MapPut("/profiles/{id}/email", (
    string id,
    UpdateEmailRequest request,
    ClaimsPrincipal principal) =>
{
    var profile = users.Values
        .FirstOrDefault(u => u.Id == id);

    if (profile is null)
        return Results.NotFound();

    var userId = principal.FindFirst(JwtRegisteredClaimNames.Sub)?.Value;

    if (profile.Id != userId)
        return Results.Forbid();

    profile.Email = request.Email;

    return Results.Ok(new
    {
        profile.Id,
        profile.Email
    });
})
.RequireAuthorization();

app.MapGet("/admin/report", () =>
{
    return Results.Ok(new
    {
        TotalUsers = users.Count,
        GeneratedAt = DateTime.UtcNow
    });
})
.RequireAuthorization("AdminOnly");

app.Run();

public record LoginRequest(
    string Username,
    string Password);

public record UpdateEmailRequest(string Email);

public class UserAccount
{
    public UserAccount(
        string id,
        string username,
        string password,
        string role,
        string email)
    {
        Id = id;
        Username = username;
        Password = password;
        Role = role;
        Email = email;
    }

    public string Id { get; }
    public string Username { get; }
    public string Password { get; }
    public string Role { get; }
    public string Email { get; set; }
}
