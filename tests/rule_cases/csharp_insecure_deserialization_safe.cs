using System.Text.Json;
class Loader {
    string Save(object o) {
        return JsonSerializer.Serialize(o);
    }
}
