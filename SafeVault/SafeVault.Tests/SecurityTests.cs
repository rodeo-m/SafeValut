using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Xunit;

public class SecurityTests
{
    private static string NewDb() =>
        $"Data Source={Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".db")};Pooling=False";

    private static HttpClient NewClient() =>
        new WebApplicationFactory<Program>()
            .WithWebHostBuilder(b =>
            {
                b.UseSetting("Db", NewDb());
                b.UseSetting("AdminPassword", "TestAdmin123!");
            })
            .CreateClient(new WebApplicationFactoryClientOptions
            {
                BaseAddress = new Uri("https://localhost")
            });

    [Theory]
    [InlineData("' OR '1'='1")]
    [InlineData("admin'--")]
    [InlineData("<script>alert(1)</script>")]
    public void BadUsernamesAreRejected(string input) =>
        Assert.False(Validator.IsValidUsername(input));

    [Fact]
    public void SqlInjectionCannotLogIn()
    {
        var store = new UserStore(NewDb());
        store.Register("maria", "maria@test.com", "Password123");

        Assert.Null(store.Login("maria'--", "whatever1"));
        Assert.Null(store.Login("maria", "' OR '1'='1"));
        Assert.Equal("user", store.Login("maria", "Password123"));
    }

    [Fact]
    public async Task ScriptTagsAreEncoded()
    {
        var html = await NewClient().GetStringAsync("/hello?name=<script>alert(1)</script>");
        Assert.DoesNotContain("<script>", html);
        Assert.Contains("&lt;script&gt;", html);
    }

    [Fact]
    public async Task GuestCannotSeeAdminPage()
    {
        var response = await NewClient().GetAsync("/admin");
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Theory]
    [InlineData("admin", "TestAdmin123!", HttpStatusCode.OK)]
    [InlineData("nikos", "Password123", HttpStatusCode.Forbidden)]
    public async Task OnlyAdminCanSeeAdminPage(string user, string password, HttpStatusCode expected)
    {
        var client = NewClient();
        await client.PostAsJsonAsync("/register", new { Username = "nikos", Email = "n@test.com", Password = "Password123" });
        var login = await client.PostAsJsonAsync("/login", new { Username = user, Password = password });
        login.EnsureSuccessStatusCode();

        var response = await client.GetAsync("/admin");
        Assert.Equal(expected, response.StatusCode);
    }
}
