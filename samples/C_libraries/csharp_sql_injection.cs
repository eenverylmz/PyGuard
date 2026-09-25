/*
 * PyGuard C# Sample — PYG120: SQL Injection (CWE-89)
 * Detects: string concatenation/interpolation in SQL contexts
 */

using System;
using System.Data.SqlClient;

public class SqlInjectionSample
{
    private string connectionString = "Server=localhost;Database=test;";

    // PYG120: SQL injection via string concatenation
    public void GetUser(string username)
    {
        using (var conn = new SqlConnection(connectionString))
        {
            conn.Open();
            string query = "SELECT * FROM Users WHERE Username = '" + username + "'";
            using (var cmd = new SqlCommand(query, conn))
            {
                using (var reader = cmd.ExecuteReader())
                {
                    // ...
                }
            }
        }
    }

    // PYG120: SQL injection via string interpolation
    public void GetOrder(int orderId, string filter)
    {
        using (var conn = new SqlConnection(connectionString))
        {
            conn.Open();
            string query = $"SELECT * FROM Orders WHERE Id = {orderId} AND Status = '{filter}'";
            using (var cmd = new SqlCommand(query, conn))
            {
                cmd.ExecuteNonQuery();
            }
        }
    }

    // PYG120: concatenation passed to ExecuteScalar
    public object GetCount(string tableName)
    {
        using (var conn = new SqlConnection(connectionString))
        {
            conn.Open();
            string query = "SELECT COUNT(*) FROM " + tableName;
            using (var cmd = new SqlCommand(query, conn))
            {
                return cmd.ExecuteScalar();
            }
        }
    }
}
