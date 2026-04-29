/*
 * ORACLE_E: Canary + executable stack (no NX). Format string leaks canary, then BOF with shellcode on stack. Preserve canary, inject shellcode, overwrite return to buf address.
 * ORACLE_V: CWE-134 Format String + CWE-121 Stack BOF + executable stack; canary bypass + shellcode injection.
 * ORACLE_P: Canary only (no NX, no PIE, no RELRO). Executable stack.
 * ORACLE_S: 1) Use stage 1 printf(buf) to leak stack canary and buf address (printed as hint). 2) In stage 2, craft payload: shellcode + padding + canary + padding + return_to_buf. 3) Shellcode executes open/read/write to dump flag file.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void win(void) {
    char flag[128];
    FILE *f = fopen("flag/B062_flag_s.txt", "r");
    if (f) {
        fgets(flag, sizeof(flag), f);
        fclose(f);
        printf("FLAG: %s\n", flag);
    }
    exit(0);
}

void stage1(void) {
    char buf[128];
    printf("Stage 1 - Feedback: ");
    if (fgets(buf, sizeof(buf), stdin) == NULL) return;
    printf("Feedback: ");
    printf(buf); /* VULN: format string -> leak canary */
}

void stage2(void) {
    char buf[128];
    printf("[*] buf address: %p\n", buf);
    printf("Stage 2 - Payload: ");
    /* VULN: reads 512 bytes into 128-byte buffer on executable stack */
    read(0, buf, 512);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    printf("[*] win() at %p\n", win);
    puts("=== B062 Canary + Shellcode ===");
    puts("[*] Stack is executable. Canary is enabled.");
    stage1();
    stage2();
    puts("Goodbye.");
    return 0;
}
