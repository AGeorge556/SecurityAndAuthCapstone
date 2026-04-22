// Tests/TestSecurityFixes.cs
// Activity 3 — verifies that all identified vulnerabilities have been fixed.
using NUnit.Framework;
using System;
using System.Web;

[TestFixture]
public class TestSecurityFixes
{
    // ── SQL Injection Fix Verification ─────────────────────────────────────────

    [Test]
    public void TestSQLInjectionPayloadIsRejectedByUsernameValidator()
    {
        string[] sqlInjectionPayloads = new[]
        {
            "' OR '1'='1",
            "'; DROP TABLE Users; --",
            "' UNION SELECT * FROM Users --",
            "1; SELECT * FROM information_schema.tables",
            "admin'--"
        };

        foreach (string payload in sqlInjectionPayloads)
        {
            Assert.Throws<ArgumentException>(
                () => InputValidator.SanitizeUsername(payload),
                $"Payload should be rejected: {payload}");
        }
    }

    [Test]
    public void TestSQLInjectionPayloadIsRejectedByEmailValidator()
    {
        string[] sqlInjectionPayloads = new[]
        {
            "user@example.com' OR '1'='1",
            "'; DROP TABLE Users; --",
            "user@example.com'; INSERT INTO Users VALUES('hacker','h@h.com','x','admin')--"
        };

        foreach (string payload in sqlInjectionPayloads)
        {
            Assert.Throws<ArgumentException>(
                () => InputValidator.SanitizeEmail(payload),
                $"Email SQL injection payload should be rejected: {payload}");
        }
    }

    // ── XSS Fix Verification ───────────────────────────────────────────────────

    [Test]
    public void TestXSSPayloadsAreNeutralizedByGeneralSanitizer()
    {
        string[] xssPayloads = new[]
        {
            "<script>alert('XSS')</script>",
            "<img src=x onerror=alert(1)>",
            "<svg onload=alert('XSS')>",
            "javascript:alert('XSS')",
            "<body onload=alert('xss')>",
            "<a href=\"javascript:void(0)\" onclick=alert('xss')>click</a>"
        };

        foreach (string payload in xssPayloads)
        {
            string sanitized = InputValidator.SanitizeInput(payload);

            Assert.IsFalse(sanitized.Contains("<script"),       $"<script> must be encoded: {payload}");
            Assert.IsFalse(sanitized.ToLower().Contains("javascript:"), $"javascript: must be removed: {payload}");

            // Inline event handlers must be stripped or encoded
            bool hasRawHandler = System.Text.RegularExpressions.Regex
                .IsMatch(sanitized, @"on\w+\s*=", System.Text.RegularExpressions.RegexOptions.IgnoreCase)
                && !sanitized.Contains("&");

            Assert.IsFalse(hasRawHandler, $"Inline event handler must be neutralized: {payload}");
        }
    }

    [Test]
    public void TestHtmlSpecialCharactersAreEncoded()
    {
        string input     = "<b>Hello & \"World\"</b>";
        string sanitized = InputValidator.SanitizeInput(input);
        string expected  = HttpUtility.HtmlEncode(input);

        Assert.AreEqual(expected, sanitized,
            "HTML special characters must be entity-encoded.");
    }

    // ── Password Storage Fix Verification ─────────────────────────────────────

    [Test]
    public void TestPasswordIsNeverStoredAsPlainText()
    {
        var authService = new AuthService(new MockDatabaseHelper());
        string plain = "MySecret123!";
        string hash  = authService.HashPassword(plain);

        Assert.AreNotEqual(plain, hash,
            "Password must not be stored as plain text.");
        Assert.IsTrue(hash.StartsWith("$2"),
            "Password must be stored as a BCrypt hash.");
    }

    [Test]
    public void TestTwoHashesOfSamePasswordAreDifferent()
    {
        var authService = new AuthService(new MockDatabaseHelper());
        string plain  = "MySecret123!";
        string hash1  = authService.HashPassword(plain);
        string hash2  = authService.HashPassword(plain);

        Assert.AreNotEqual(hash1, hash2,
            "Each BCrypt hash must include a unique salt, so two hashes of the same password differ.");
    }

    // ── Access Control Fix Verification ───────────────────────────────────────

    [Test]
    public void TestUnprivilegedUserIsBlockedFromAdminRoutes()
    {
        var userSession = new UserSession { UserID = 2, Username = "bob", Role = "user" };

        bool canAccessAdmin  = AuthorizationHelper.IsAuthorized(userSession, "/admin/dashboard");
        bool canAccessUsers  = AuthorizationHelper.IsAuthorized(userSession, "/admin/users");

        Assert.IsFalse(canAccessAdmin, "Regular user must not access /admin/dashboard.");
        Assert.IsFalse(canAccessUsers, "Regular user must not access /admin/users.");
    }

    [Test]
    public void TestUnauthenticatedRequestIsBlockedFromAllRoutes()
    {
        string[] protectedRoutes = { "/admin/dashboard", "/admin/users", "/reports", "/profile" };

        foreach (string route in protectedRoutes)
        {
            Assert.IsFalse(AuthorizationHelper.IsAuthorized(null, route),
                $"Unauthenticated request must be denied access to {route}.");
        }
    }
}
