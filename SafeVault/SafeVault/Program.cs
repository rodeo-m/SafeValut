using System.Net;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(o =>
    {
        o.Cookie.HttpOnly = true;
        o.Cookie.SecurePolicy = CookieSecurePolicy.Always;
        o.Cookie.SameSite = SameSiteMode.Strict;
        o.Events.OnRedirectToLogin = c => { c.Response.StatusCode = 401; return Task.CompletedTask; };
        o.Events.OnRedirectToAccessDenied = c => { c.Response.StatusCode = 403; return Task.CompletedTask; };
    });
builder.Services.AddAuthorization();

var app = builder.Build();
var users = new UserStore(app.Configuration["Db"] ?? "Data Source=safevault.db");

var adminPassword = app.Configuration["AdminPassword"];
if (adminPassword != null) users.Register("admin", "admin@safevault.local", adminPassword, "admin");

app.UseAuthentication();
app.UseAuthorization();

app.MapPost("/register", (RegisterForm f) =>
    users.Register(f.Username, f.Email, f.Password)
        ? Results.Ok("Account created")
        : Results.BadRequest("Could not create account"));

app.MapPost("/login", async (LoginForm f, HttpContext http) =>
{
    var role = users.Login(f.Username, f.Password);
    if (role == null) return Results.Unauthorized();

    var identity = new ClaimsIdentity(new[]
    {
        new Claim(ClaimTypes.Name, f.Username),
        new Claim(ClaimTypes.Role, role)
    }, CookieAuthenticationDefaults.AuthenticationScheme);
    await http.SignInAsync(new ClaimsPrincipal(identity));
    return Results.Ok("Logged in");
});

app.MapGet("/hello", (string name) =>
    Results.Content($"<h1>Hello {WebUtility.HtmlEncode(name)}</h1>", "text/html"));

app.MapGet("/profile", (ClaimsPrincipal u) => $"You are {u.Identity!.Name}")
    .RequireAuthorization();

app.MapGet("/admin", () => "Welcome to the admin area")
    .RequireAuthorization(p => p.RequireRole("admin"));

app.Run();

public record RegisterForm(string Username, string Email, string Password);
public record LoginForm(string Username, string Password);
public partial class Program { }
