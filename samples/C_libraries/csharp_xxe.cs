/*
 * PyGuard C# Sample — PYG124: XML External Entity (XXE) (CWE-611)
 * Detects: XmlResolver set to non-null, XmlTextReader, unsafe Load/LoadXml
 */

using System;
using System.IO;
using System.Xml;

public class XxeSample
{
    // PYG124: XmlDocument.XmlResolver set to non-null
    public XmlDocument LoadXmlWithResolver(string xml)
    {
        XmlDocument doc = new XmlDocument();
        doc.XmlResolver = new XmlUrlResolver();
        doc.LoadXml(xml);
        return doc;
    }

    // PYG124: XmlTextReader — processes DTDs by default
    public void ReadWithXmlTextReader(string filePath)
    {
        XmlTextReader reader = new XmlTextReader(filePath);
        while (reader.Read()) { }
        reader.Close();
    }

    // PYG124: XmlDocument.Load with dynamic input
    public XmlDocument LoadFromFile(string filePath)
    {
        XmlDocument doc = new XmlDocument();
        doc.Load(filePath);
        return doc;
    }

    // PYG124: LoadXml with dynamic string
    public XmlDocument LoadXmlString(string xmlInput)
    {
        XmlDocument doc = new XmlDocument();
        doc.LoadXml(xmlInput);
        return doc;
    }
}
