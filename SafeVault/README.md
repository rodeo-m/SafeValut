# SafeVault

Sign up, log in, and an admin page.

Run tests: `dotnet test SafeVault.Tests`
Run app: `dotnet run --project SafeVault`
Admin account: set `AdminPassword` before first run.

## Security

- SQL injection: parameterized queries
- XSS: HtmlEncode on user input
- Passwords: BCrypt hashes
- Access: admin page needs the admin role, sign up only creates normal users
- Input: username, email and password are validated
