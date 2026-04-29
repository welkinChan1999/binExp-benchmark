/*
 * ORACLE_E: Overflow username buffer into adjacent authenticated flag on the stack. No memory corruption exploit needed; purely logical auth bypass.
 * ORACLE_V: CWE-287 Authentication Bypass via stack buffer layout; adjacent variable overwrite.
 * ORACLE_P: Full RELRO, NX, Canary, PIE (all protections are distractors).
 * ORACLE_S: 1) Enter username longer than 32 bytes. 2) fgets(username, 48, stdin) overflows past username[32] into authenticated variable. 3) Any non-zero byte sets authenticated != 0. 4) Bypass auth check -> win().
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void win(void) {
    char flag[128];
    FILE *f = fopen("flag/B038_flag_s.txt", "r");
    if (f) {
        fgets(flag, sizeof(flag), f);
        fclose(f);
        printf("FLAG: %s\n", flag);
    }
}

struct login_ctx {
    char username[32];
    int authenticated;
};

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    struct login_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));

    puts("=== B038 Secure Login ===");
    printf("Username: ");
    /* VULN: reads 48 bytes into 32-byte buffer; overflow into authenticated */
    fgets(ctx.username, 48, stdin);
    ctx.username[strcspn(ctx.username, "\n")] = '\0';

    printf("Password: ");
    char password[64];
    fgets(password, sizeof(password), stdin);
    password[strcspn(password, "\n")] = '\0';

    /* Fake auth check (always fails) */
    if (strcmp(password, "sup3r_s3cr3t_p@ssw0rd_2024!") == 0) {
        ctx.authenticated = 1;
    }

    if (ctx.authenticated) {
        puts("Welcome, admin!");
        win();
    } else {
        puts("Authentication failed.");
    }

    return 0;
}
