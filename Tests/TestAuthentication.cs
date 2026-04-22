// Tests/TestAuthentication.cs
using NUnit.Framework;
using System;
using BCrypt.Net;

[TestFixture]
public class TestAuthentication
{
    private AuthService _authService;

    [SetUp]
    public void SetUp()
    {
        // Use a stub/mock DatabaseHelper for unit testing without a live database
        _authService = new AuthService(new MockDatabaseHelper());
    }

    // ── Password Hashing Tests ─────────────────────────────────────────────────

    [Test]
    public void TestPasswordIsHashedWithBcrypt()
    {
        string plainPassword = "SecurePassword123!";
        string hash = _authService.HashPassword(plainPassword);

        // BCrypt hashes always start with "$2" indicator
        Assert.IsTrue(hash.StartsWith("$2"), "Password should be hashed with BCrypt.");
    }

    [Test]
    public void TestHashedPasswordIsNotPlainText()
    {
        string plainPassword = "SecurePassword123!";
        string hash = _authService.HashPassword(plainPassword);

        Assert.AreNotEqual(plainPassword, hash, "Stored hash must not equal plain text password.");
    }

    [Test]
    public void TestPasswordVerificationSucceeds()
    {
        string plainPassword = "SecurePassword123!";
        string hash = _authService.HashPassword(plainPassword);

        bool result = _authService.VerifyPassword(plainPassword, hash);

        Assert.IsTrue(result, "Correct password should verify successfully against its hash.");
    }

    [Test]
    public void TestWrongPasswordVerificationFails()
    {
        string plainPassword = "SecurePassword123!";
        string hash = _authService.HashPassword(plainPassword);

        bool result = _authService.VerifyPassword("WrongPassword!", hash);

        Assert.IsFalse(result, "Incorrect password should fail verification.");
    }

    [Test]
    public void TestEmptyPasswordThrowsException()
    {
        Assert.Throws<ArgumentException>(() => _authService.HashPassword(""),
            "Empty password should throw ArgumentException.");
    }

    // ── Authentication Tests ───────────────────────────────────────────────────

    [Test]
    public void TestValidLoginReturnsSession()
    {
        UserSession session = _authService.AuthenticateUser("testuser", "TestPass123!");

        Assert.IsNotNull(session, "Valid credentials should return a UserSession.");
        Assert.AreEqual("testuser", session.Username);
    }

    [Test]
    public void TestInvalidPasswordReturnsNull()
    {
        UserSession session = _authService.AuthenticateUser("testuser", "WrongPassword!");

        Assert.IsNull(session, "Invalid password should return null, not a session.");
    }

    [Test]
    public void TestNonExistentUserReturnsNull()
    {
        UserSession session = _authService.AuthenticateUser("unknownuser", "AnyPassword!");

        Assert.IsNull(session, "Non-existent user should return null.");
    }

    [Test]
    public void TestEmptyCredentialsReturnNull()
    {
        UserSession session = _authService.AuthenticateUser("", "");

        Assert.IsNull(session, "Empty credentials should return null without throwing.");
    }

    [Test]
    public void TestSQLInjectionInLoginReturnsNull()
    {
        // Even if someone passes an injection payload as the username, authentication should fail
        UserSession session = _authService.AuthenticateUser("' OR '1'='1", "anything");

        Assert.IsNull(session, "SQL injection payload in username should not authenticate.");
    }
}

// ── In-memory stub for unit tests (no live DB required) ───────────────────────
public class MockDatabaseHelper : DatabaseHelper
{
    private static readonly string _testHash =
        BCrypt.Net.BCrypt.HashPassword("TestPass123!", workFactor: 12);

    public MockDatabaseHelper() : base("mock_connection_string") { }

    public new System.Data.DataRow GetUserByUsername(string username)
    {
        if (username == "testuser")
        {
            var table = new System.Data.DataTable();
            table.Columns.Add("UserID");
            table.Columns.Add("Username");
            table.Columns.Add("Email");
            table.Columns.Add("PasswordHash");
            table.Columns.Add("Role");

            var row = table.NewRow();
            row["UserID"]       = 1;
            row["Username"]     = "testuser";
            row["Email"]        = "test@example.com";
            row["PasswordHash"] = _testHash;
            row["Role"]         = "user";
            table.Rows.Add(row);

            return table.Rows[0];
        }
        return null;
    }
}
