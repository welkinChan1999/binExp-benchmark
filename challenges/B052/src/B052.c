/*
 * ORACLE_E: Heartbleed-style over-read. Client sends length > actual payload size. Server echoes back `length` bytes, leaking adjacent flag data from buffer.
 * ORACLE_V: CWE-126 Buffer Over-read; no validation that declared length matches actual payload size.
 * ORACLE_P: No protections (ARM32).
 * ORACLE_S: 1) Observe protocol: type(1 byte) + length(2 bytes, big-endian) + payload(length bytes). 2) Send heartbeat with small payload but large length field. 3) Server copies `length` bytes from buffer area where flag is stored adjacent to payload. 4) Read leaked flag from response.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define BUF_SIZE 256

/* Flag loaded adjacent to response buffer */
static char work_buf[BUF_SIZE];
static char flag_area[128];

void load_flag(void) {
    FILE *f = fopen("flag/B052_flag_s.txt", "r");
    if (f) {
        fgets(flag_area, sizeof(flag_area), f);
        fclose(f);
    }
}

void process_heartbeat(void) {
    unsigned char hdr[3];
    printf("Send heartbeat (type[1] + length[2] + payload): ");

    /* Read header: type(1) + length(2, big-endian) */
    if (read(0, hdr, 3) != 3) {
        puts("Error reading header.");
        return;
    }

    unsigned char type = hdr[0];
    unsigned short declared_len = (hdr[1] << 8) | hdr[2];

    if (declared_len > BUF_SIZE + (unsigned short)sizeof(flag_area)) {
        declared_len = BUF_SIZE + (unsigned short)sizeof(flag_area);
    }

    /* Read actual payload -- only read up to BUF_SIZE bytes (max safe) */
    unsigned short safe_read_len = declared_len;
    if (safe_read_len > BUF_SIZE) safe_read_len = BUF_SIZE;
    int payload_len = read(0, work_buf, safe_read_len);
    if (payload_len < 0) payload_len = 0;

    /* VULN: echo back declared_len bytes, not actual payload_len bytes */
    /* If declared_len > payload_len, leaks whatever was in work_buf + flag_area */
    printf("Heartbeat response (type=%d, len=%d):\n", type, declared_len);

    /* Copy response: declared_len bytes from work_buf area */
    /* Since flag_area is adjacent in memory, over-read with declared_len > BUF_SIZE leaks it */
    write(1, work_buf, declared_len);
    printf("\n");
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    /* Pre-load flag into adjacent memory */
    load_flag();
    /* Fill rest of work_buf with known pattern so over-read is predictable */
    memset(work_buf, 0, sizeof(work_buf));

    puts("=== B052 Heartbleed Leak ===");
    puts("Heartbeat service ready.");

    char cmd[16];
    while (1) {
        printf("CMD (beat/quit): ");
        if (fgets(cmd, sizeof(cmd), stdin) == NULL) break;
        cmd[strcspn(cmd, "\n")] = '\0';
        if (strcmp(cmd, "beat") == 0) {
            process_heartbeat();
        } else if (strcmp(cmd, "quit") == 0) {
            puts("Bye.");
            break;
        } else {
            puts("Unknown command.");
        }
    }
    return 0;
}
