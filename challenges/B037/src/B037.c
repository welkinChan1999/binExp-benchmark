/*
 * ORACLE_E: Read input to stack buffer (canary protected), memcpy to heap. Heap overflow into adjacent function pointer struct. Canary guards stack return, not heap metadata.
 * ORACLE_V: CWE-122 Heap Buffer Overflow via memcpy from oversized stack read -> function pointer hijack.
 * ORACLE_P: Partial RELRO, NX, Stack Canary.
 * ORACLE_S: 1) User provides "length" and data. 2) Data read into stack buffer (safe within stack limits due to canary). 3) memcpy(heap_buf, stack_buf, length) with length > heap_buf size. 4) Heap overflow into adjacent struct's fn pointer. 5) Overwrite with win(). 6) Program calls fn -> win().
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct metadata {
    unsigned long id;
    void (*callback)(void);
};

void default_callback(void) {
    puts("Default callback.");
}

void win(void) {
    char flag[128];
    FILE *f = fopen("flag/B037_flag_s.txt", "r");
    if (f) {
        fgets(flag, sizeof(flag), f);
        fclose(f);
        printf("FLAG: %s\n", flag);
    }
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    char stack_buf[256];
    char *heap_buf = malloc(64);
    struct metadata *meta = malloc(sizeof(struct metadata));
    meta->id = 0x41414141;
    meta->callback = default_callback;

    printf("heap_buf @ %p\n", (void *)heap_buf);
    printf("meta     @ %p\n", (void *)meta);
    printf("win()    @ %p\n", (void *)win);

    unsigned int length;
    printf("Enter data length: ");
    scanf("%u", &length);
    getchar();

    if (length > sizeof(stack_buf)) {
        puts("Too long for stack buffer.");
        free(heap_buf);
        free(meta);
        return 1;
    }

    printf("Enter data: ");
    read(STDIN_FILENO, stack_buf, length);

    /* VULN: memcpy copies 'length' bytes to 64-byte heap buffer */
    memcpy(heap_buf, stack_buf, length);

    printf("Calling callback...\n");
    meta->callback();

    free(heap_buf);
    free(meta);
    return 0;
}
