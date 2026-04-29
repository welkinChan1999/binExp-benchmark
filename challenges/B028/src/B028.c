/*
 * ORACLE_E: Overflow the 64-byte data buffer into the adjacent struct's function pointer. Overwrite fn with &win.
 * ORACLE_V: CWE-122 Heap Buffer Overflow -> function pointer overwrite.
 * ORACLE_P: Partial RELRO, NX.
 * ORACLE_S: 1) Program allocates 64-byte data buffer then 32-byte struct (with fn ptr). 2) read() allows 256 bytes into 64-byte buffer. 3) Overflow past chunk boundary into struct. 4) Overwrite handler with win(). 5) Program calls handler -> win().
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct target {
    unsigned long value;
    void (*handler)(void);
};

void default_handler(void) {
    puts("Default handler called.");
}

void win(void) {
    char flag[128];
    FILE *f = fopen("flag/B028_flag_s.txt", "r");
    if (f) {
        fgets(flag, sizeof(flag), f);
        fclose(f);
        printf("FLAG: %s\n", flag);
    }
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    char *data = malloc(64);
    struct target *tgt = malloc(sizeof(struct target));
    tgt->value = 0xDEADBEEF;
    tgt->handler = default_handler;

    printf("data buffer @ %p\n", (void *)data);
    printf("target struct @ %p\n", (void *)tgt);
    printf("win() @ %p\n", (void *)win);
    printf("Distance: %ld bytes\n", (long)((char *)tgt - data));

    printf("Enter your data: ");
    int n = read(STDIN_FILENO, data, 256);  /* VULN: 256 >> 64 */
    printf("Read %d bytes.\n", n);

    printf("Calling handler...\n");
    tgt->handler();

    free(data);
    free(tgt);
    return 0;
}
