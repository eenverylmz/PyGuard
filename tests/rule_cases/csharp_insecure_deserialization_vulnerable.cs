using System.Runtime.Serialization.Formatters.Binary;
class Loader {
    object Load(System.IO.Stream s) {
        var f = new BinaryFormatter();
        return f.Deserialize(s);
    }
}
