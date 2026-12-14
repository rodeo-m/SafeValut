using System.Text.RegularExpressions;

public static class Validator
{
    public static bool IsValidUsername(string? name) =>
        name != null && Regex.IsMatch(name, @"\A[A-Za-z0-9_]{3,20}\z");

    public static bool IsValidEmail(string? email) =>
        email != null && email.Length <= 100 &&
        Regex.IsMatch(email, @"\A[^@\s<>'""]+@[^@\s<>'""]+\.[A-Za-z]{2,}\z");

    public static bool IsValidPassword(string? password) =>
        password != null && password.Length >= 8 &&
        System.Text.Encoding.UTF8.GetByteCount(password) <= 72;
}
