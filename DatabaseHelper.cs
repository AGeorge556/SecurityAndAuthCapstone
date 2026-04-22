// DatabaseHelper.cs
using System;
using System.Data;
using System.Data.SqlClient;

public class DatabaseHelper
{
    private readonly string _connectionString;

    public DatabaseHelper(string connectionString)
    {
        _connectionString = connectionString;
    }

    // Retrieves a user record by username using a parameterized query to prevent SQL injection
    public DataRow GetUserByUsername(string username)
    {
        string sanitizedUsername = InputValidator.SanitizeUsername(username);

        using (SqlConnection conn = new SqlConnection(_connectionString))
        using (SqlCommand cmd = new SqlCommand(
            "SELECT UserID, Username, Email, PasswordHash, Role FROM Users WHERE Username = @Username", conn))
        {
            cmd.Parameters.Add("@Username", SqlDbType.NVarChar, 100).Value = sanitizedUsername;

            conn.Open();
            using (SqlDataAdapter adapter = new SqlDataAdapter(cmd))
            {
                DataTable table = new DataTable();
                adapter.Fill(table);
                return table.Rows.Count > 0 ? table.Rows[0] : null;
            }
        }
    }

    // Inserts a new user using parameterized values to prevent SQL injection
    public void InsertUser(string username, string email, string passwordHash, string role = "user")
    {
        string sanitizedUsername = InputValidator.SanitizeUsername(username);
        string sanitizedEmail    = InputValidator.SanitizeEmail(email);

        using (SqlConnection conn = new SqlConnection(_connectionString))
        using (SqlCommand cmd = new SqlCommand(
            "INSERT INTO Users (Username, Email, PasswordHash, Role) VALUES (@Username, @Email, @PasswordHash, @Role)",
            conn))
        {
            cmd.Parameters.Add("@Username",     SqlDbType.NVarChar, 100).Value = sanitizedUsername;
            cmd.Parameters.Add("@Email",        SqlDbType.NVarChar, 100).Value = sanitizedEmail;
            cmd.Parameters.Add("@PasswordHash", SqlDbType.NVarChar, 255).Value = passwordHash;
            cmd.Parameters.Add("@Role",         SqlDbType.NVarChar, 50).Value  = role;

            conn.Open();
            cmd.ExecuteNonQuery();
        }
    }

    // Searches users by email using a parameterized LIKE query
    public DataTable SearchUsersByEmail(string emailFragment)
    {
        string sanitized = InputValidator.SanitizeInput(emailFragment);

        using (SqlConnection conn = new SqlConnection(_connectionString))
        using (SqlCommand cmd = new SqlCommand(
            "SELECT UserID, Username, Email, Role FROM Users WHERE Email LIKE @EmailFragment", conn))
        {
            cmd.Parameters.Add("@EmailFragment", SqlDbType.NVarChar, 102).Value = "%" + sanitized + "%";

            conn.Open();
            using (SqlDataAdapter adapter = new SqlDataAdapter(cmd))
            {
                DataTable table = new DataTable();
                adapter.Fill(table);
                return table;
            }
        }
    }
}
