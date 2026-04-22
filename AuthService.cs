// AuthService.cs
using System;
using BCrypt.Net;

public class AuthService
{
    private readonly DatabaseHelper _db;

    public AuthService(DatabaseHelper db)
    {
        _db = db;
    }

    // Hashes a plain-text password using bcrypt with a work factor of 12
    public string HashPassword(string plainTextPassword)
    {
        if (string.IsNullOrWhiteSpace(plainTextPassword))
            throw new ArgumentException("Password cannot be empty.");

        return BCrypt.Net.BCrypt.HashPassword(plainTextPassword, workFactor: 12);
    }

    // Verifies a plain-text password against a stored bcrypt hash
    public bool VerifyPassword(string plainTextPassword, string storedHash)
    {
        if (string.IsNullOrWhiteSpace(plainTextPassword) || string.IsNullOrWhiteSpace(storedHash))
            return false;

        return BCrypt.Net.BCrypt.Verify(plainTextPassword, storedHash);
    }

    // Authenticates a user by username and password.
    // Returns a UserSession on success, or null on failure.
    public UserSession AuthenticateUser(string username, string password)
    {
        if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(password))
            return null;

        var userRow = _db.GetUserByUsername(username);
        if (userRow == null)
            return null;

        string storedHash = userRow["PasswordHash"].ToString();

        if (!VerifyPassword(password, storedHash))
            return null;

        return new UserSession
        {
            UserID   = Convert.ToInt32(userRow["UserID"]),
            Username = userRow["Username"].ToString(),
            Email    = userRow["Email"].ToString(),
            Role     = userRow["Role"].ToString()
        };
    }

    // Registers a new user with a hashed password
    public void RegisterUser(string username, string email, string plainTextPassword, string role = "user")
    {
        string passwordHash = HashPassword(plainTextPassword);
        _db.InsertUser(username, email, passwordHash, role);
    }
}

// Represents an authenticated user's session data
public class UserSession
{
    public int    UserID   { get; set; }
    public string Username { get; set; }
    public string Email    { get; set; }
    public string Role     { get; set; }
}
