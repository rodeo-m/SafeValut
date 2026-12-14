using Microsoft.Data.Sqlite;

public class UserStore
{
    private readonly string _connection;

    public UserStore(string connection)
    {
        _connection = connection;
        using var db = Open();
        var cmd = db.CreateCommand();
        cmd.CommandText = @"CREATE TABLE IF NOT EXISTS Users (
            Username TEXT PRIMARY KEY, Email TEXT, PasswordHash TEXT, Role TEXT)";
        cmd.ExecuteNonQuery();
    }

    private SqliteConnection Open()
    {
        var db = new SqliteConnection(_connection);
        db.Open();
        return db;
    }

    public bool Register(string username, string email, string password, string role = "user")
    {
        if (!Validator.IsValidUsername(username) || !Validator.IsValidEmail(email) ||
            !Validator.IsValidPassword(password)) return false;

        using var db = Open();
        var cmd = db.CreateCommand();
        cmd.CommandText = "INSERT OR IGNORE INTO Users VALUES ($u, $e, $p, $r)";
        cmd.Parameters.AddWithValue("$u", username);
        cmd.Parameters.AddWithValue("$e", email);
        cmd.Parameters.AddWithValue("$p", BCrypt.Net.BCrypt.HashPassword(password));
        cmd.Parameters.AddWithValue("$r", role);
        return cmd.ExecuteNonQuery() == 1;
    }

    public string? Login(string? username, string? password)
    {
        if (!Validator.IsValidUsername(username) || !Validator.IsValidPassword(password)) return null;

        using var db = Open();
        var cmd = db.CreateCommand();
        cmd.CommandText = "SELECT PasswordHash, Role FROM Users WHERE Username = $u";
        cmd.Parameters.AddWithValue("$u", username);
        using var row = cmd.ExecuteReader();

        if (!row.Read()) return null;
        return BCrypt.Net.BCrypt.Verify(password, row.GetString(0)) ? row.GetString(1) : null;
    }
}
