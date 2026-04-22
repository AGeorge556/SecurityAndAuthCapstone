// InputValidator.cs
using System;
using System.Text.RegularExpressions;
using System.Web;

public class InputValidator
{
    // Sanitizes a username by stripping any characters that are not alphanumeric or underscores
    public static string SanitizeUsername(string input)
    {
        if (string.IsNullOrWhiteSpace(input))
            throw new ArgumentException("Username cannot be empty.");

        // Remove anything that is not a letter, digit, or underscore
        string sanitized = Regex.Replace(input, @"[^\w]", "");

        if (sanitized.Length == 0)
            throw new ArgumentException("Username contains no valid characters.");

        if (sanitized.Length > 100)
            sanitized = sanitized.Substring(0, 100);

        return sanitized;
    }

    // Validates and sanitizes an email address
    public static string SanitizeEmail(string input)
    {
        if (string.IsNullOrWhiteSpace(input))
            throw new ArgumentException("Email cannot be empty.");

        // HTML-encode to neutralize any embedded tags or scripts
        string encoded = HttpUtility.HtmlEncode(input.Trim());

        // Validate the format using a standard email regex
        string emailPattern = @"^[^@\s]+@[^@\s]+\.[^@\s]+$";
        if (!Regex.IsMatch(encoded, emailPattern))
            throw new ArgumentException("Email format is invalid.");

        if (encoded.Length > 100)
            throw new ArgumentException("Email exceeds maximum allowed length.");

        return encoded;
    }

    // General-purpose sanitizer that HTML-encodes input and strips dangerous patterns
    public static string SanitizeInput(string input)
    {
        if (input == null)
            return string.Empty;

        // HTML-encode to prevent XSS
        string encoded = HttpUtility.HtmlEncode(input);

        // Strip any lingering script-related keywords
        encoded = Regex.Replace(encoded, @"javascript\s*:", "", RegexOptions.IgnoreCase);
        encoded = Regex.Replace(encoded, @"on\w+\s*=", "", RegexOptions.IgnoreCase);

        return encoded;
    }
}
