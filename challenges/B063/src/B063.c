/*
 * ORACLE_E: x86 ASLR but no canary, no PIE. Leaks puts@GOT resolved address. Student calculates libc base and does ret2libc (system("/bin/sh") or reads flag).
 * ORACLE_V: CWE-121 Stack Buffer Overflow; ret2libc with ASLR bypass via GOT leak.
 * ORACLE_P: NX, ASLR, Partial RELRO (no canary, no PIE).
 * ORACLE_S: 1) Program prints resolved puts() address from GOT. 2) Calculate libc base = puts_addr - puts_offset. 3) Calculate system() and "/bin/sh" addresses. 4) Overflow buffer (no canary). 5) Overwrite saved EIP with system(), set up stack: system + dummy_ret + binsh_addr.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void win(void) {
    char flag[128];
    FILE *f = fopen("flag/B063_flag_s.txt", "r");
    if (f) {
        fgets(flag, sizeof(flag), f);
        fclose(f);
        printf("FLAG: %s\n", flag);
    }
    exit(0);
}

void vuln(void) {
    char buf[64];
    printf("Input: ");
    /* VULN: reads 256 bytes into 64-byte buffer, no canary */
    read(0, buf, 256);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    puts("=== B063 ASLR Ret2Libc (x86) ===");
    printf("[*] puts() is at: %p\n", puts);
    printf("[*] win() is at: %p\n", win);

    vuln();
    puts("Done.");
    return 0;
}
