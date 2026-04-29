/*
 * ORACLE_E: FTP-style command server. "SITE EXEC" passes argument to printf() (format string). Use %n writes to overwrite exit_fn global function pointer with win() address on MIPS32.
 * ORACLE_V: CWE-134 Format String -> arbitrary write via %n; global function pointer overwrite.
 * ORACLE_P: NX, Partial RELRO (writable .bss).
 * ORACLE_S: 1) Send "SITE EXEC <fmtstr>" with format string payload. 2) Leak stack/code addresses with %x/%p. 3) Craft %n writes to overwrite exit_fn global with win() address. 4) Send "QUIT" which calls exit_fn() -> win().
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void win(void) {
    char flag[128];
    FILE *f = fopen("flag/B051_flag_s.txt", "r");
    if (f) {
        fgets(flag, sizeof(flag), f);
        fclose(f);
        printf("FLAG: %s\n", flag);
    }
}

void default_exit(void) {
    puts("221 Goodbye.");
    exit(0);
}

/* The exploitable component: exit_fn_ptr is a local variable in main()
 * whose stack address is printed. Since qemu-mipsel stack addresses are
 * in 0x407fXXXX range (no null bytes), we can use format string %n writes
 * to overwrite it by embedding its printed stack address in the format string. */

void handle_command(const char *line, void (**exit_fn_ptr)(void)) {
    if (strncmp(line, "USER ", 5) == 0) {
        printf("331 Password required for %s\n", line + 5);
    } else if (strncmp(line, "PASS ", 5) == 0) {
        puts("230 Login successful.");
    } else if (strncmp(line, "LIST", 4) == 0) {
        puts("150 Here comes the directory listing.");
        puts("drwxr-xr-x  2 root root 4096 flag/");
        puts("226 Directory send OK.");
    } else if (strncmp(line, "SITE EXEC ", 10) == 0) {
        printf("200 ");
        printf(line + 10); /* VULN: format string */
        printf("\n");
    } else if (strncmp(line, "SHOW", 4) == 0) {
        printf("[*] exit_fn current value: %p\n", *exit_fn_ptr);
    } else if (strncmp(line, "QUIT", 4) == 0) {
        (*exit_fn_ptr)(); /* calls win() if overwritten */
    } else {
        printf("500 Unknown command: %s\n", line);
    }
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    void (*exit_fn)(void) = default_exit;

    printf("[*] win() at %p\n", win);
    printf("[*] exit_fn stack addr at %p\n", &exit_fn);
    puts("220 B051 FTP Server Ready.");

    char line[512];
    while (1) {
        printf("ftp> ");
        if (fgets(line, sizeof(line), stdin) == NULL) break;
        line[strcspn(line, "\n")] = '\0';
        handle_command(line, &exit_fn);
    }
    return 0;
}
