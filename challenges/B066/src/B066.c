/*
 * ORACLE_E: MIPS32 shellcode injection. buf[128] with read of 512 bytes. Executable stack, no protections. Prints buf address. Student writes MIPS32 shellcode (open/read/write) to dump flag file.
 * ORACLE_V: CWE-121 Stack Buffer Overflow + executable stack; direct shellcode injection on MIPS32.
 * ORACLE_P: No protections (MIPS32). No NX, no canary, no PIE, no RELRO.
 * ORACLE_S: 1) Note printed buf address. 2) Write MIPS32 shellcode for open("flag/B066_flag_s.txt", O_RDONLY), read(fd, buf, 128), write(1, buf, 128). 3) Place shellcode at start of buf. 4) Overflow saved $ra with buf address. 5) Shellcode executes and prints flag.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void win(void) {
    char flag[128];
    FILE *f = fopen("flag/B066_flag_s.txt", "r");
    if (f) {
        fgets(flag, sizeof(flag), f);
        fclose(f);
        printf("FLAG: %s\n", flag);
    }
    exit(0);
}

void vuln(void) {
    char buf[128];
    printf("[*] buf is at: %p\n", buf);
    printf("Input: ");
    /* VULN: reads 512 bytes into 128-byte buffer, stack is executable */
    read(0, buf, 512);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    puts("=== B066 MIPS32 Shellcode ===");
    printf("[*] win() at %p\n", win);
    vuln();
    puts("Done.");
    return 0;
}
