// Tests/TestInputValidation.cs
using NUnit.Framework;
using System;

[TestFixture]
public class TestInputValidation
{
    // ── SQL Injection Tests ────────────────────────────────────────────────────

    [Test]
    public void TestForSQLInjection()
    {
        // Classic SQL injection payload
        string maliciousInput = "' OR '1'='1";

        // SanitizeUsername strips non-word characters, so the payload becomes empty or harmless
        Assert.Throws<ArgumentException>(() => InputValidator.SanitizeUsername(maliciousInput),
            "SQL injection payload should be rejected by username sanitizer.");
    }

    [Test]
    public void TestSQLInjectionWithDropTable()
    {
        string maliciousInput = "admin'; DROP TABLE Users; --";

        Assert.Throws<ArgumentException>(() => InputValidator.SanitizeUsername(maliciousInput),
            "DROP TABLE injection payload should be rejected.");
    }

    [Test]
    public void TestSQLInjectionInEmail()
    {
        string maliciousEmail = "user@example.com' OR '1'='1";

        Assert.Throws<ArgumentException>(() => InputValidator.SanitizeEmail(maliciousEmail),
            "SQL injection in email field should be rejected.");
    }

    [Test]
    public void TestSQLInjectionUnionSelect()
    {
        string maliciousInput = "' UNION SELECT username, password FROM Users --";

        Assert.Throws<ArgumentException>(() => InputValidator.SanitizeUsername(maliciousInput),
            "UNION SELECT injection payload should be rejected.");
    }

    // ── XSS Tests ─────────────────────────────────────────────────────────────

    [Test]
    public void TestForXSS()
    {
        string maliciousScript = "<script>alert('XSS')</script>";

        string sanitized = InputValidator.SanitizeInput(maliciousScript);

        // The output must not contain a raw <script> tag
        Assert.IsFalse(sanitized.Contains("<script>"),
            "XSS script tag must be encoded and neutralized.");
    }

    [Test]
    public void TestXSSWithImageOnError()
    {
        string maliciousInput = "<img src=x onerror=alert('XSS')>";

        string sanitized = InputValidator.SanitizeInput(maliciousInput);

        Assert.IsFalse(sanitized.Contains("onerror="),
            "XSS onerror event handler must be removed.");
    }

    [Test]
    public void TestXSSWithJavascriptProtocol()
    {
        string maliciousInput = "javascript:alert('XSS')";

        string sanitized = InputValidator.SanitizeInput(maliciousInput);

        Assert.IsFalse(sanitized.ToLower().Contains("javascript:"),
            "javascript: protocol must be stripped from input.");
    }

    [Test]
    public void TestXSSWithInlineEventHandler()
    {
        string maliciousInput = "Hello <b onmouseover=alert('xss')>World</b>";

        string sanitized = InputValidator.SanitizeInput(maliciousInput);

        Assert.IsFalse(sanitized.Contains("onmouseover="),
            "Inline event handler must be stripped from input.");
    }

    // ── Valid Input Tests ──────────────────────────────────────────────────────

    [Test]
    public void TestValidUsernamePassesSanitization()
    {
        string validUsername = "JohnDoe_123";
        string result = InputValidator.SanitizeUsername(validUsername);
        Assert.AreEqual(validUsername, result, "Valid username should pass through unchanged.");
    }

    [Test]
    public void TestValidEmailPassesSanitization()
    {
        string validEmail = "john.doe@example.com";
        string result = InputValidator.SanitizeEmail(validEmail);
        Assert.IsNotNull(result, "Valid email should pass sanitization.");
    }
}
