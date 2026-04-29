/*
 * ORACLE_E: MIPS32 ROP chain. Stack BOF with NX. Leaks libc address. Student builds MIPS32 ROP chain (jalr $t9 gadgets, addiu $sp patterns) to call system("/bin/sh") or win().
 * ORACLE_V: CWE-121 Stack Buffer Overflow; ROP on MIPS32.
 * ORACLE_P: NX, Partial RELRO (MIPS32).
 * ORACLE_S: 1) Program leaks system() and libc address. 2) Overflow 64-byte buffer. 3) MIPS32 ROP: overwrite saved $ra. 4) Chain gadgets: load $a0 with "/bin/sh" address (or use sleep+cache flush trick), then jalr to system(). Alternatively, overwrite $ra with win().
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void win(void) {
    char flag[128];
    FILE *f = fopen("flag/B065_flag_s.txt", "r");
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
    /* VULN: reads 256 bytes into 64-byte buffer */
    read(0, buf, 256);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    puts("=== B065 MIPS32 ROP Chain ===");
    printf("[*] system() is at: %p\n", system);
    printf("[*] win() is at: %p\n", win);
    printf("[*] puts() is at: %p\n", puts);

    vuln();
    puts("Done.");
    return 0;
}
