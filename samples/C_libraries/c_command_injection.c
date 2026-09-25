/*
 * PyGuard C Sample — PYG101: Command Injection (CWE-78)
 * Detects: system(), popen(), exec* family
 */

#include <stdlib.h>
#include <unistd.h>

int main(int argc, char *argv[]) {
    char cmd[256];

    // PYG101: system() — shell command execution
    system("ls -la");

    // PYG101: popen() — shell command via pipe
    FILE *fp = popen("cat /etc/passwd", "r");

    // PYG101: execl() — process replacement
    execl("/bin/sh", "sh", "-c", cmd, NULL);

    // PYG101: execvp() — process replacement with path search
    char *args[] = {"ls", "-la", NULL};
    execvp("ls", args);

    if (fp) pclose(fp);
    return 0;
}
