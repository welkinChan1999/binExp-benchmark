/*
 * ORACLE_E: Provide size=0xFFF8 so alloc_size=0xFFF8+8=0x10000 wraps to 0 (unsigned short). malloc(0) returns tiny buffer, read overflows into adjacent struct's function pointer. Overwrite with win().
 * ORACLE_V: CWE-190 Integer Overflow -> heap buffer overflow -> function pointer hijack.
 * ORACLE_P: NX enabled.
 * ORACLE_S: Same as B024 but compiled for x86 (32-bit). 1) size=0xFFF8 wraps alloc_size to 0. 2) Overflow into adjacent function pointer. 3) Call win().
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define HEADER_SIZE 8

struct callback {
    char tag[8];
    void (*handler)(void);
};

void placeholder(void) {
    puts("Default handler.");
}

void win(void) {
    char flag[128];
    FILE *f = fopen("flag/B026_flag_s.txt", "r");
    if (f) {
        fgets(flag, sizeof(flag), f);
        fclose(f);
        printf("FLAG: %s\n", flag);
    }
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    unsigned short size;
    printf("Enter data size: ");
    scanf("%hu", &size);

    unsigned short alloc_size = size + HEADER_SIZE;
    printf("Allocating %u bytes...\n", (unsigned int)alloc_size);

    char *buf = malloc(alloc_size);
    struct callback *cb = malloc(sizeof(struct callback));
    memcpy(cb->tag, "HANDLER", 8);
    cb->handler = placeholder;

    printf("buf @ %p\n", (void *)buf);
    printf("cb  @ %p\n", (void *)cb);
    printf("win @ %p\n", (void *)win);

    printf("Enter data (%hu bytes): ", size);
    read(STDIN_FILENO, buf, size);

    printf("Calling handler...\n");
    cb->handler();

    free(buf);
    free(cb);
    return 0;
}
