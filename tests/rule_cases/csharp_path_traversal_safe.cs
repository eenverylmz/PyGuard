using System.IO;
class Files {
    string Read() {
        return File.ReadAllText("/etc/app.conf");
    }
}
