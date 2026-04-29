/*
 * ORACLE_E: Config file reader with "exec" directive that passes argument to system(). Student provides config with "exec cat flag/B058_flag_s.txt" to read the flag.
 * ORACLE_V: CWE-78 OS Command Injection; unsanitized config directive runs arbitrary commands.
 * ORACLE_P: No protections (MIPS32).
 * ORACLE_S: 1) Provide config input (stdin or file) containing line "exec cat flag/B058_flag_s.txt". 2) Parser reads lines, matches "exec" directive, passes rest of line to system(). 3) Flag is printed.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void process_config(FILE *fp) {
    char line[256];
    int line_num = 0;

    while (fgets(line, sizeof(line), fp) != NULL) {
        line_num++;
        line[strcspn(line, "\n")] = '\0';

        /* Skip empty lines and comments */
        if (line[0] == '\0' || line[0] == '#') continue;

        if (strncmp(line, "set ", 4) == 0) {
            printf("[config:%d] SET %s\n", line_num, line + 4);
        } else if (strncmp(line, "log ", 4) == 0) {
            printf("[config:%d] LOG %s\n", line_num, line + 4);
        } else if (strncmp(line, "exec ", 5) == 0) {
            printf("[config:%d] EXEC %s\n", line_num, line + 5);
            system(line + 5); /* VULN: command injection */
        } else {
            printf("[config:%d] UNKNOWN directive: %s\n", line_num, line);
        }
    }
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    puts("=== B058 Config Command Injection ===");

    FILE *fp;
    if (argc > 1) {
        fp = fopen(argv[1], "r");
        if (!fp) {
            printf("Cannot open config file: %s\n", argv[1]);
            return 1;
        }
        printf("[*] Reading config from: %s\n", argv[1]);
    } else {
        fp = stdin;
        puts("[*] Reading config from stdin (end with EOF):");
    }

    process_config(fp);

    if (fp != stdin) fclose(fp);
    puts("[*] Config processing complete.");
    return 0;
}
