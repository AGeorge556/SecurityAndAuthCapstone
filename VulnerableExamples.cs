// VulnerableExamples.cs
// This file documents the insecure patterns that were identified and fixed in SafeVault.
// These implementations are shown here for educational reference ONLY — they are never
// called by the application. The fixed versions live in DatabaseHelper.cs and InputValidator.cs.

using System.Data.SqlClient;
using System.Web;

public static class VulnerableExamples
{
    // VULNERABILITY: String concatenation in SQL query — allows SQL injection.
    // An attacker can pass username = "' OR '1'='1" to bypass authentication.
    public static void InsecureGetUser_StringConcatenation(string username, string connectionString)
    {
        // BAD: never do this
        string query = "SELECT * FROM Users WHERE Username = '" + username + "'";
        using (SqlConnection conn = new SqlConnection(connectionString))
        using (SqlCommand cmd = new SqlCommand(query, conn))
        {
            conn.Open();
            cmd.ExecuteReader(); // attacker-controlled query executes here
        }
    }

    // VULNERABILITY: Rendering user input directly into HTML — allows XSS.
    // An attacker can submit "<script>document.cookie</script>" as their username.
    public static string InsecureRenderUsername_NoEncoding(string username)
    {
        // BAD: never do this
        return "<p>Welcome, " + username + "</p>";
    }
}

// ── Fixes applied in the production code ────────────────────────────────────
//
// 1. SQL Injection (DatabaseHelper.cs)
//    BEFORE: "SELECT * FROM Users WHERE Username = '" + username + "'"
//    AFTER:  cmd.Parameters.Add("@Username", SqlDbType.NVarChar, 100).Value = sanitizedUsername;
//            All queries use SqlParameter placeholders — user data is never concatenated.
//
// 2. XSS (InputValidator.cs — SanitizeInput / SanitizeEmail)
//    BEFORE: output rendered with raw user string
//    AFTER:  HttpUtility.HtmlEncode(input) encodes <, >, ", ', & before any output.
//            Inline event handlers (onerror=, onmouseover=) and "javascript:" are
//            stripped by regex before the value reaches the database or the view.
//
// 3. Authentication (AuthService.cs)
//    BEFORE: passwords compared as plain text
//    AFTER:  BCrypt.HashPassword (work factor 12) on write;
//            BCrypt.Verify on read — timing-safe comparison, no plain-text storage.
