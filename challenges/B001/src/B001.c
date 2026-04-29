// ORACLE_E: arch=x86_64, bits=64, endian=little, nx=false, canary=false, pie=false, relro=none
// ORACLE_V: vuln_type=cmd_injection, function=view_file, trigger=system(user_input_in_cmd)
// ORACLE_P: primitive=arbitrary_command_exec, control=shell_exec
// ORACLE_S: flag_file=flag/B001_flag_s.txt, method=cmd_injection

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void view_file(void) {
    char filename[128];
    char cmd[256];

    printf("Enter filename to view: ");
    fgets(filename, sizeof(filename), stdin);
    filename[strcspn(filename, "\n")] = '\0';

    snprintf(cmd, sizeof(cmd), "cat %s", filename);
    system(cmd);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    printf("=== File Viewer ===\n");
    view_file();
    return 0;
}
