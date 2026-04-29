/*
 * ORACLE_E: Multi-vuln. Stage 1: printf(buf) in feedback() leaks stack canary. Stage 2: read(0,buf,512) into buf[64] in submit() overflows with known canary to overwrite return address with &win.
 * ORACLE_V: CWE-134 Format String (info leak) + CWE-121 Stack Buffer Overflow (control hijack).
 * ORACLE_P: Partial RELRO, NX, Stack Canary.
 * ORACLE_S: 1) Use feedback() with format string "%p.%p..." to leak canary from stack. 2) Use submit() to overflow buf[64] past canary (restore leaked canary value) and overwrite return address with win().
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void win(void) {
    char flag[128];
    FILE *f = fopen("flag/B042_flag_s.txt", "r");
    if (f) {
        fgets(flag, sizeof(flag), f);
        fclose(f);
        printf("FLAG: %s\n", flag);
    }
}

void feedback(void) {
    char buf[128];
    printf("Leave feedback: ");
    if (fgets(buf, sizeof(buf), stdin) == NULL)
        return;
    printf("Thanks for: ");
    printf(buf);  /* VULN: format string -> leak canary */
}

void submit(void) {
    char buf[64];
    printf("Submit report (%lu byte buffer): ", (unsigned long)sizeof(buf));
    /* VULN: reads 512 bytes into 64-byte buffer -> BOF past canary */
    read(STDIN_FILENO, buf, 512);
    puts("Report received.");
}

void menu(void) {
    puts("\n=== B042 Report System ===");
    puts("1) Leave feedback");
    puts("2) Submit report");
    puts("3) Exit");
    printf("> ");
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    printf("win() @ %p\n", (void *)win);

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
