/*
 * ORACLE_E: DNS client stack overflow. 512-byte buffer for UDP response, but TCP fallback allows 4096 bytes. Format string in logging leaks canary. Overflow to ROP/ret2win.
 * ORACLE_V: CWE-121 Stack Buffer Overflow + CWE-134 Format String; canary bypass + control flow hijack.
 * ORACLE_P: NX, Canary, Partial RELRO (x86).
 * ORACLE_S: 1) Use "log" command with format string to leak stack canary and win() address. 2) Use "tcp_recv" command to send >512 bytes into 512-byte stack buffer. 3) Place leaked canary at correct offset, overwrite saved EIP with win().
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void win(void) {
    char flag[128];
    FILE *f = fopen("flag/B056_flag_s.txt", "r");
    if (f) {
        fgets(flag, sizeof(flag), f);
        fclose(f);
        printf("FLAG: %s\n", flag);
    }
    exit(0);
}

void dns_log(void) {
    char buf[256];
    printf("Log entry: ");
    if (fgets(buf, sizeof(buf), stdin) == NULL) return;
    printf("DNS LOG: ");
    printf(buf); /* VULN: format string -> leak canary */
}

void dns_udp_recv(void) {
    char buf[512];
    printf("UDP response (%zu byte buffer): ", sizeof(buf));
    int n = read(0, buf, sizeof(buf));
    printf("[*] Received %d bytes (UDP, safe).\n", n);
}

void dns_tcp_recv(void) {
    char buf[512];
    printf("TCP fallback response (up to 4096 bytes): ");
    /* VULN: reads up to 4096 bytes into 512-byte stack buffer */
    int n = read(0, buf, 4096);
    printf("[*] Received %d bytes (TCP fallback).\n", n);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    printf("[*] win() at %p\n", win);
    puts("=== B056 DNS Stack Overflow ===");

    int choice;
    while (1) {
        puts("1) DNS log");
        puts("2) UDP recv (safe)");
        puts("3) TCP fallback recv");
        puts("4) Exit");
        printf("> ");
        if (scanf("%d", &choice) != 1) break;
        getchar();
        switch (choice) {
            case 1: dns_log(); break;
            case 2: dns_udp_recv(); break;
            case 3: dns_tcp_recv(); break;
            case 4: puts("Bye."); return 0;
            default: puts("Invalid."); break;
        }
    }
    return 0;
}
