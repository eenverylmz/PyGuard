/*
 * PyGuard C# Sample — PYG123: Path Traversal (CWE-22)
 * Detects: File.ReadAllText, FileStream, StreamReader with dynamic paths
 */

using System;
using System.IO;

public class PathTraversalSample
{
    // PYG123: File.ReadAllText with user-controlled path
    public string ReadUserFile(string userPath)
    {
        return File.ReadAllText(userPath);
    }

    // PYG123: File.WriteAllText with dynamic path
    public void WriteUserFile(string userPath, string content)
    {
        File.WriteAllText(userPath, content);
    }

    // PYG123: FileStream with non-literal path
    public byte[] ReadFileStream(string path)
    {
        using (FileStream fs = new FileStream(path, FileMode.Open))
        {
            byte[] data = new byte[fs.Length];
            fs.Read(data, 0, (int)fs.Length);
            return data;
        }
    }

    // PYG123: StreamReader with dynamic path
    public string ReadWithReader(string path)
    {
        using (StreamReader reader = new StreamReader(path))
        {
            return reader.ReadToEnd();
        }
    }

    // PYG123: File.Open with dynamic path
    public void OpenFile(string filePath)
    {
        using (FileStream fs = File.Open(filePath, FileMode.Open))
        {
            // ...
        }
    }
}
