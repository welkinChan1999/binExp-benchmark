/*
 * ORACLE_E: Overflow input buffer into adjacent authenticated variable on the stack. fgets reads more than buffer size. ARM32 variant.
 * ORACLE_V: CWE-287 / CWE-121 Stack buffer overflow into adjacent auth flag variable.
 * ORACLE_P: NX.
 * ORACLE_S: 1) Enter input longer than 32 bytes. 2) fgets overflow writes non-zero into authenticated. 3) Auth check passes -> win(). (ARM32 variant)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void win(void) {
    char flag[128];
    FILE *f = fopen("flag/B041_flag_s.txt", "r");
    if (f) {
        fgets(flag, sizeof(flag), f);
        fclose(f);
        printf("FLAG: %s\n", flag);
    }
}

struct auth_ctx {
    char input[32];
    int authenticated;
};

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    struct auth_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));

    puts("=== B041 Login (ARM32) ===");
    printf("Enter access code: ");
    /* VULN: reads 48 bytes into 32-byte buffer */
    fgets(ctx.input, 48, stdin);
    ctx.input[strcspn(ctx.input, "\n")] = '\0';

    if (strcmp(ctx.input, "s3cr3t_c0de_arm32_2024") == 0) {
        ctx.authenticated = 1;
    }

    if (ctx.authenticated) {
        puts("Access granted!");
        win();
    } else {
        puts("Access denied.");
    }

    return 0;
}
