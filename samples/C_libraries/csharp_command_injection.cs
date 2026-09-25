/*
 * PyGuard C# Sample — PYG125: Command Injection (CWE-78)
 * Detects: Process.Start with dynamic arguments, ProcessStartInfo
 */

using System;
using System.Diagnostics;

public class CommandInjectionSample
{
    // PYG125: Process.Start with user-controlled filename
    public void RunCommand(string fileName)
    {
        Process.Start(fileName);
    }

    // PYG125: Process.Start with dynamic arguments
    public void RunWithArgs(string exePath, string arguments)
    {
        Process.Start(exePath, arguments);
    }

    // PYG125: Process.Start with dynamic args (overload)
    public void RunCommandWithArgs(string userCmd, string userArgs)
    {
        Process.Start(userCmd, userArgs);
    }

    // PYG125: ProcessStartInfo with dynamic FileName
    public void RunWithStartInfo(string fileName, string args)
    {
        ProcessStartInfo psi = new ProcessStartInfo();
        psi.FileName = fileName;
        psi.Arguments = args;
        psi.UseShellExecute = false;
        Process.Start(psi);
    }

    // PYG125: ProcessStartInfo created with dynamic args via constructor
    public void RunWithConstructor(string userInput)
    {
        ProcessStartInfo info = new ProcessStartInfo(userInput);
        Process.Start(info);
    }
}
