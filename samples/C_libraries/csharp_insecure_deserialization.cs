/*
 * PyGuard C# Sample — PYG122: Insecure Deserialization (CWE-502)
 * Detects: BinaryFormatter, LosFormatter, unsafe deserialization APIs
 */

using System;
using System.IO;
using System.Runtime.Serialization.Formatters.Binary;
using System.Web.UI;

public class DeserializationSample
{
    // PYG122: BinaryFormatter — inherently unsafe
    public object DeserializeData(byte[] data)
    {
        BinaryFormatter formatter = new BinaryFormatter();
        using (MemoryStream ms = new MemoryStream(data))
        {
            return formatter.Deserialize(ms);
        }
    }

    // PYG122: LosFormatter — can execute arbitrary code
    public object DeserializeLos(string input)
    {
        LosFormatter formatter = new LosFormatter();
        return formatter.Deserialize(input);
    }

    // PYG122: ObjectStateFormatter — can execute arbitrary code
    public object DeserializeState(string input)
    {
        ObjectStateFormatter formatter = new ObjectStateFormatter();
        return formatter.Deserialize(input);
    }

    // PYG122: SoapFormatter — can execute arbitrary code
    public object DeserializeSoap(byte[] data)
    {
        var formatter = new System.Runtime.Serialization.Formatters.Soap.SoapFormatter();
        using (MemoryStream ms = new MemoryStream(data))
        {
            return formatter.Deserialize(ms);
        }
    }
}
