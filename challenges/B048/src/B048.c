/*
 * ORACLE_E: x86 format string leaks stack canary, then stack BOF with canary bypass to overwrite return address with win().
 * ORACLE_V: CWE-134 Format String + CWE-121 Stack Buffer Overflow; canary bypass via information leak.
 * ORACLE_P: NX, Canary enabled (must leak canary to bypass).
 * ORACLE_S: 1) Use feedback input with format string (e.g. %11$x on x86) to leak stack canary value. 2) In second input, overflow buffer placing leaked canary at correct offset. 3) Overwrite saved EIP with address of win().
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void win(void) {
    char flag[128];
    FILE *f = fopen("flag/B048_flag_s.txt", "r");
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
    printf("Echo: ");
    printf(buf); /* VULN: format string -> leak canary */
}

void stage2(void) {
    char buf[64];
    printf("Stage 2 - Name: ");
    read(0, buf, 256); /* VULN: stack BOF */
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    printf("[*] win() at %p\n", win);
    puts("=== B048 FmtStr + BOF (x86 Canary) ===");
    stage1();
    stage2();
    puts("Done.");
    return 0;
}
