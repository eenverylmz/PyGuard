/*
 * PyGuard C# Sample — PYG126: Hardcoded Secrets (CWE-798)
 * Detects: fields with sensitive names initialized to non-placeholder values
 */

using System;

public class HardcodedSecretsSample
{
    // PYG126: hardcoded password
    private string password = "SuperSecret123!";

    // PYG126: hardcoded API key
    private string apiKey = "AKIAIOSFODNN7EXAMPLEKEY";

    // PYG126: hardcoded secret
    private string secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

    // PYG126: hardcoded connection string with password
    private string connectionString = "Server=localhost;Database=prod;User Id=admin;Password=HardCodedPass123;";

    // PYG126: hardcoded token
    private string accessToken = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0";

    // PYG126: hardcoded signing key
    private string signingKey = "base64encodedSigningKeyHereNotAPlaceholder";

    // Safe: placeholder value
    private string placeholderKey = "<your-key-here>";

    // Safe: not a sensitive name
    private string applicationName = "PyGuard Demo Application";

    public HardcodedSecretsSample()
    {
        // Constructor
    }
}
