using System.Diagnostics;
class Runner {
    void Run(string cmd) {
        Process.Start("cmd.exe", "/c " + cmd);
    }
}
