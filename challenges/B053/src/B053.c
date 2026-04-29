/*
 * ORACLE_E: Tunable string parser overflows fixed stack buffer. Earlier menu option has printf(buf) to leak canary. Two-stage: leak canary+return address via fmtstr, then overflow tunable parser to ROP/ret2win.
 * ORACLE_V: CWE-121 Stack Buffer Overflow in parser + CWE-134 Format String for info leak; CVE-2023-4911 inspired.
 * ORACLE_P: NX, Canary, ASLR.
 * ORACLE_S: 1) Use option 1 (log) with format string to leak stack canary and return address. 2) Use option 2 (parse tunables) with long tunable string to overflow buf[128]. 3) Place leaked canary at correct offset. 4) Overwrite return address with win().
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void win(void) {
    char flag[128];
    FILE *f = fopen("flag/B053_flag_s.txt", "r");
    if (f) {
        fgets(flag, sizeof(flag), f);
        fclose(f);
        printf("FLAG: %s\n", flag);
    }
    exit(0);
}

void log_message(void) {
    char buf[256];
    printf("Log message: ");
    if (fgets(buf, sizeof(buf), stdin) == NULL) return;
    printf("LOG: ");
    printf(buf); /* VULN: format string -> leak canary and addresses */
}

void parse_tunables(void) {
    char buf[128];

    printf("Enter tunable string (key=val:key=val:...): ");
    fflush(stdout);

    /* VULN: reads up to 512 bytes directly into buf[128] -- stack buffer overflow */
    ssize_t n = read(0, buf, 512);
    if (n <= 0) return;
    /* Null-terminate for printing (but overflow already happened) */
    if (n < 512) buf[n] = '\0';

    printf("Parsed tunables:\n%s\n", buf);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    printf("[*] win() at %p\n", win);
    puts("=== B053 Tunables BOF ===");

    int choice;
    while (1) {
        puts("1) Log message");
        puts("2) Parse tunables");
        puts("3) Exit");
        printf("> ");
        if (scanf("%d", &choice) != 1) break;
        getchar();
        switch (choice) {
            case 1: log_message(); break;
            case 2: parse_tunables(); break;
            case 3: puts("Bye."); return 0;
            default: puts("Invalid."); break;
        }
    }
    return 0;
}
