/*
 * ORACLE_E: ARM32 multi-vuln: format string leaks PIE code address, then stack BOF to ret2win.
 * ORACLE_V: CWE-134 Format String + CWE-121 Stack Buffer Overflow; information leak then control flow hijack.
 * ORACLE_P: NX enabled (no shellcode); PIE (need leak).
 * ORACLE_S: 1) Send format string (e.g. %11$x) to leak code section address. 2) Calculate win() offset. 3) Send oversized input to overflow buf and overwrite saved LR with win() address on ARM32.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void win(void) {
    char flag[128];
    FILE *f = fopen("flag/B047_flag_s.txt", "r");
    if (f) {
        fgets(flag, sizeof(flag), f);
        fclose(f);
        printf("FLAG: %s\n", flag);
    }
}

void feedback(void) {
    char buf[64];
    printf("Leave feedback: ");
    if (fgets(buf, sizeof(buf), stdin) == NULL) return;
    printf("Thanks: ");
    printf(buf); /* VULN: format string leak */
}

void vuln(void) {
    char buf[64];
    printf("Enter your name: ");
    read(0, buf, 256); /* VULN: stack BOF */
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    puts("=== B047 ARM32 FmtStr + Ret2Win ===");
    feedback();
    vuln();
    puts("Goodbye.");
    return 0;
}
