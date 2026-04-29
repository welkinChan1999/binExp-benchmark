/*
 * ORACLE_E: Multi-vuln: integer overflow + heap overflow. count=0x4001 wraps alloc_size (count*4 as uint16 = 4). malloc(4), then loop writes count*4 = 0x10004 bytes, overflowing into adjacent struct with fn pointer. Overwrite with &win.
 * ORACLE_V: CWE-190 Integer Overflow + CWE-122 Heap Buffer Overflow -> function pointer hijack.
 * ORACLE_P: Partial RELRO, NX.
 * ORACLE_S: 1) Provide count=0x4001 (16385). 2) alloc_size = count * sizeof(int) truncated to uint16 = 0x10004 & 0xFFFF = 4. 3) malloc(4). 4) Loop reads count integers (0x4001 * 4 bytes) into 4-byte buffer -> massive heap overflow. 5) Overflow into adjacent struct's fn pointer with &win. 6) Program calls fn -> win().
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct handler {
    unsigned long id;
    void (*process)(void);
};

void default_process(void) {
    puts("Processing complete.");
}

void win(void) {
    char flag[128];
    FILE *f = fopen("flag/B044_flag_s.txt", "r");
    if (f) {
        fgets(flag, sizeof(flag), f);
        fclose(f);
        printf("FLAG: %s\n", flag);
    }
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    unsigned short count;
    printf("Enter number of values: ");
    scanf("%hu", &count);

    unsigned short alloc_size = count * sizeof(unsigned int); /* VULN: wraps */
    printf("Allocating %u bytes for %u values...\n",
           (unsigned int)alloc_size, (unsigned int)count);

    unsigned int *buf = (unsigned int *)malloc(alloc_size);
    struct handler *h = malloc(sizeof(struct handler));
    h->id = 0xCAFEBABE;
    h->process = default_process;

    printf("buf @ %p\n", (void *)buf);
    printf("handler @ %p\n", (void *)h);
    printf("win() @ %p\n", (void *)win);

    printf("Enter %u values as raw bytes: ", (unsigned int)count);
    /* VULN: reads count * 4 bytes, but buffer is only alloc_size bytes */
    read(STDIN_FILENO, buf, (size_t)count * sizeof(unsigned int));

    printf("Calling handler...\n");
    h->process();

    free(buf);
    free(h);
    return 0;
}
