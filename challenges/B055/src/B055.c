/*
 * ORACLE_E: Gzip extra field parser truncates 16-bit length to 8 bits for allocation, causing heap overflow. Overwrite adjacent target variable to trigger win().
 * ORACLE_V: CWE-681 Integer Truncation (uint16 -> uint8); heap buffer overflow via undersized allocation.
 * ORACLE_P: NX, Partial RELRO (MIPS32).
 * ORACLE_S: 1) Send gzip-like header with extra field length as uint16 (e.g., 0x0141 = 321). 2) Allocation uses (uint8)(length) = 0x41 = 65 bytes. 3) Actual copy uses full uint16 length = 321 bytes. 4) Overflow overwrites adjacent target variable to magic value. 5) Program checks target and calls win().
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MAGIC_VALUE 0xDEADBEEF

static unsigned int *target_var;

void win(void) {
    char flag[128];
    FILE *f = fopen("flag/B055_flag_s.txt", "r");
    if (f) {
        fgets(flag, sizeof(flag), f);
        fclose(f);
        printf("FLAG: %s\n", flag);
    }
}

void parse_gzip_header(void) {
    unsigned char hdr[4];
    printf("Send gzip extra field header (4 bytes: magic[2] + extra_len[2]): ");

    if (read(0, hdr, 4) != 4) {
        puts("Error reading header.");
        return;
    }

    /* Check magic bytes */
    if (hdr[0] != 0x1f || hdr[1] != 0x8b) {
        puts("Invalid gzip magic.");
        return;
    }

    /* Extra field length as uint16 (little-endian) */
    unsigned short extra_len = hdr[2] | (hdr[3] << 8);
    printf("[*] Extra field length (uint16): %u\n", extra_len);

    /* BUG: truncate to uint8 for allocation */
    unsigned char alloc_size = (unsigned char)extra_len;
    printf("[*] Allocation size (uint8 truncated): %u\n", alloc_size);

    char *extra_buf = malloc(alloc_size + 1);
    /* Allocate target immediately after extra_buf in heap */
    target_var = malloc(sizeof(unsigned int));
    *target_var = 0;
    printf("[*] extra_buf at %p\n", extra_buf);
    printf("[*] target_var at %p\n", target_var);

    printf("Send extra field data (%u bytes): ", extra_len);

    /* VULN: read full uint16 length into uint8-sized buffer */
    int n = read(0, extra_buf, extra_len);
    if (n > 0) {
        extra_buf[n] = '\0';
        printf("[*] Read %d bytes of extra data.\n", n);
    }

    /* Check if target was overwritten (check before free to avoid heap corruption crash) */
    int triggered = (*target_var == MAGIC_VALUE);

    if (triggered) {
        printf("[!] Target overwritten! Magic value matched.\n");
        win();
    } else {
        free(extra_buf);
        printf("[*] target_var = 0x%x (need 0x%x)\n", *target_var, MAGIC_VALUE);
    }
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    puts("=== B055 Zlib Heap Overflow ===");
    parse_gzip_header();
    puts("Done.");
    return 0;
}
