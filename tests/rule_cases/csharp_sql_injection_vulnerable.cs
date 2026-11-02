class Repo {
    void Find(string name) {
        var sql = "SELECT * FROM users WHERE name = '" + name + "'";
    }
}
