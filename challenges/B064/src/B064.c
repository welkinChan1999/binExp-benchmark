/*
 * ORACLE_E: ARM32 ret2libc. Stack BOF with NX. Program leaks system() address. Student builds ARM32 ROP chain to call system("/bin/sh") or win().
 * ORACLE_V: CWE-121 Stack Buffer Overflow; ret2libc on ARM32.
 * ORACLE_P: NX, Partial RELRO (ARM32).
 * ORACLE_S: 1) Program leaks system() address. 2) Overflow 64-byte buffer to overwrite saved LR. 3) Build ARM32 ROP chain: use pop {r0, pc} gadget to set r0 = address of "/bin/sh" string, then jump to system(). Alternatively, jump directly to win().
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void win(void) {
    char flag[128];
    FILE *f = fopen("flag/B064_flag_s.txt", "r");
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

    puts("=== B064 ARM32 Ret2Libc ===");
    printf("[*] system() is at: %p\n", system);
    printf("[*] win() is at: %p\n", win);

    vuln();
    puts("Done.");
    return 0;
}
