/*
 * ORACLE_E: DNS label parser heap overflow. Data copy loop lacks bounds check on output buffer, allowing overflow into adjacent DnsResult struct. Overwrite handler function pointer with win().
 * ORACLE_V: CWE-122 Heap Buffer Overflow; no bounds check in DNS label data copy loop.
 * ORACLE_P: NX, Partial RELRO.
 * ORACLE_S: 1) Send DNS response with segment data that overflows label_buf (64 bytes). 2) Continue writing bytes to reach DnsResult->handler at label_buf+0x70. 3) Overwrite handler with win() address. 4) Parser calls result->handler() which now points to win().
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define LABEL_BUF_SIZE 64

typedef struct {
    char data[32];
    void (*handler)(void);
} DnsResult;

void win(void) {
    char flag[128];
    FILE *f = fopen("flag/B054_flag_s.txt", "r");
    if (f) {
        fgets(flag, sizeof(flag), f);
        fclose(f);
        printf("FLAG: %s\n", flag);
    }
}

void default_handler(void) {
    puts("[dns] default handler");
}

/*
 * Parse DNS-style label: length-prefixed segments.
 * Format: [len][data][len][data]...[0x00]
 * Output: "seg1.seg2.seg3."
 *
 * BUG: appends trailing '.' even when buffer is exactly full -> off-by-one.
 */
void parse_dns_label(const unsigned char *response, size_t resp_len) {
    char *label_buf = malloc(LABEL_BUF_SIZE);
    DnsResult *result = malloc(sizeof(DnsResult));
    result->handler = default_handler;
    memset(result->data, 0, sizeof(result->data));

    printf("[*] label_buf at %p (%d bytes)\n", label_buf, LABEL_BUF_SIZE);
    printf("[*] DnsResult at %p (handler at %p)\n", result, &result->handler);

    size_t pos = 0;
    size_t out = 0;

    while (pos < resp_len) {
        unsigned char seg_len = response[pos++];
        if (seg_len == 0) break;
        if (pos + seg_len > resp_len) break;

        /* Copy segment -- VULN: no bounds check on out vs LABEL_BUF_SIZE */
        for (unsigned char i = 0; i < seg_len; i++) {
            label_buf[out++] = response[pos++];
        }

        /* append dot separator (only if within buffer) */
        if (out < LABEL_BUF_SIZE)
            label_buf[out++] = '.';
    }

    /* Null terminate if space */
    if (out < LABEL_BUF_SIZE)
        label_buf[out] = '\0';

    printf("[*] Parsed label (%zu bytes): ", out);
    fwrite(label_buf, 1, out < LABEL_BUF_SIZE ? out : LABEL_BUF_SIZE, stdout);
    printf("\n");

    printf("[*] Running DNS handler...\n");
    result->handler(); /* may call overwritten pointer */

    free(label_buf);
    free(result);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    printf("[*] win() at %p\n", win);
    puts("=== B054 Nginx Off-by-One DNS ===");
    puts("Send DNS response (raw bytes, max 256):");

    unsigned char response[256];
    int n = read(0, response, sizeof(response));
    if (n <= 0) {
        puts("No data.");
        return 1;
    }

    parse_dns_label(response, (size_t)n);
    return 0;
}
