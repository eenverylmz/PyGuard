using System.IO;
class Files {
    string Read(string name) {
        return File.ReadAllText(name);
    }
}
