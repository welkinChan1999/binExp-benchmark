/*
 * ORACLE_E: MIPS32 format string + stack BOF. Stage 1: printf(buf) leaks canary. Stage 2: read overflow with canary preservation to overwrite return address with win().
 * ORACLE_V: CWE-134 Format String + CWE-121 Stack Buffer Overflow; canary leak and bypass on MIPS32.
 * ORACLE_P: NX, Canary, Partial RELRO (MIPS32).
 * ORACLE_S: 1) Use stage 1 input with format specifiers to leak stack canary from stack. 2) In stage 2, send oversized input to overflow 64-byte buffer. 3) Place leaked canary at correct stack offset to pass canary check. 4) Overwrite saved return address ($ra) with win().
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void win(void) {
    char flag[128];
    FILE *f = fopen("flag/B061_flag_s.txt", "r");
    if (f) {
        fgets(flag, sizeof(flag), f);
        fclose(f);
        printf("FLAG: %s\n", flag);
    }
    exit(0);
}

void stage1(void) {
    char buf[128];
    printf("Stage 1 - Echo service: ");
    if (fgets(buf, sizeof(buf), stdin) == NULL) return;
    printf("Echo: ");
    printf(buf); /* VULN: format string -> leak canary */
}

void stage2(void) {
    char buf[64];
    printf("Stage 2 - Input: ");
    /* VULN: reads up to 256 bytes into 64-byte buffer */
    read(0, buf, 256);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    printf("[*] win() at %p\n", win);
    puts("=== B061 MIPS FmtStr + BOF ===");
    stage1();
    stage2();
    puts("Goodbye.");
    return 0;
}
