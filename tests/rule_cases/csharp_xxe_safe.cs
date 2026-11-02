using System.Xml;
class Xml {
    void Parse(string xml) {
        var doc = new XmlDocument();
        doc.XmlResolver = null;
        doc.LoadXml(xml);
    }
}
