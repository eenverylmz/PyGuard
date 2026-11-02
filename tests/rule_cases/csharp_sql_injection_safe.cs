class Repo {
    void Find(System.Data.SqlClient.SqlCommand cmd, string name) {
        cmd.CommandText = "SELECT * FROM users WHERE name = @name";
        cmd.Parameters.AddWithValue("@name", name);
        cmd.ExecuteReader();
    }
}
