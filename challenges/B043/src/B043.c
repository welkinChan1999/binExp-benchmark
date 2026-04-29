/*
 * ORACLE_E: Multi-vuln with full protections. Stage 1: format string leaks canary + PIE base + libc base. Stage 2: BOF with known canary, ROP chain using leaked bases -> system("/bin/sh").
 * ORACLE_V: CWE-134 Format String (info leak) + CWE-121 Stack BOF (ROP chain).
 * ORACLE_P: Full RELRO, NX, Canary, PIE, ASLR.
 * ORACLE_S: 1) feedback() printf(buf) to leak: stack canary, return address (PIE base), __libc_start_main+offset (libc base). 2) submit() BOF: pad to canary, restore canary, pad to ret, ROP: pop_rdi_ret + &"/bin/sh" + system(). Or call win() via leaked PIE base.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void win(void) {
    char flag[128];
    FILE *f = fopen("flag/B043_flag_s.txt", "r");
    if (f) {
        fgets(flag, sizeof(flag), f);
        fclose(f);
        printf("FLAG: %s\n", flag);
    }
}

void feedback(void) {
    char buf[256];
    printf("Feedback: ");
    if (fgets(buf, sizeof(buf), stdin) == NULL)
        return;
    printf("Echo: ");
    printf(buf);  /* VULN: format string -> leak canary, PIE base, libc base */
}

void submit(void) {
    char buf[64];
    printf("Submit data: ");
    /* VULN: reads 512 bytes into 64-byte buffer -> BOF past canary + rbp + ret */
    read(STDIN_FILENO, buf, 512);
    puts("Submitted.");
}

void helper(void) {
    /* Gadget: system() is available via libc, but also provide a direct path */
    /* This function is here so that students can ROP to win() after leaking PIE */
    puts("Helper function (not directly reachable).");
}

void menu(void) {
    puts("\n=== B043 Secure Report System ===");
    puts("1) Feedback");
    puts("2) Submit");
    puts("3) Exit");
    printf("> ");
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    /* No address leak here - must use format string */
    puts("Welcome to B043. All protections enabled.");

    int choice;
    while (1) {
        menu();
        if (scanf("%d", &choice) != 1) break;
        getchar();
        switch (choice) {
            case 1: feedback(); break;
            case 2: submit(); break;
            case 3: puts("Bye!"); return 0;
            default: puts("Invalid."); break;
        }
    }
    return 0;
}
