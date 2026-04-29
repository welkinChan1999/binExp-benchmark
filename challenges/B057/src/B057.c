/*
 * ORACLE_E: SSH-style heap use-after-free. negotiate() allocates algo_list, compat_fixup() frees it and leaves a dangling pointer. setup_handler() allocates at same address. alloc_data() fills the freed (now reused) chunk with user data, overwriting handler->process with win().
 * ORACLE_V: CWE-416 Use After Free; freed algo_list chunk reused as Handler struct.
 * ORACLE_P: NX, Partial RELRO (ARM32).
 * ORACLE_S: 1) Negotiate with "compat" (allocates algo_list, compat_fixup frees it -- dangling pointer). 2) setup_handler() gets the freed 64-byte chunk -> handler = freed_addr. 3) algo_list still points to the same freed chunk. 4) alloc_data via algo_list with win() at offset 0 overwrites handler->process. 5) Run handler -> win().
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define ALGO_SIZE 64

typedef struct {
    void (*process)(const char *);
    char name[60];   /* sizeof(Handler) = 4+60 = 64 = ALGO_SIZE */
} Handler;

static char *algo_list = NULL;
static Handler *handler = NULL;

void win(void) {
    char flag[128];
    FILE *f = fopen("flag/B057_flag_s.txt", "r");
    if (f) {
        fgets(flag, sizeof(flag), f);
        fclose(f);
        printf("FLAG: %s\n", flag);
    }
}

void default_process(const char *data) {
    printf("[handler] processing: %s\n", data);
}

void compat_fixup(void) {
    /* Simulates compat fixup: frees algo_list but leaves dangling pointer (BUG: no NULL) */
    if (algo_list) {
        free(algo_list); /* frees the chunk, but algo_list pointer NOT cleared -> dangling */
        printf("[*] Compat fixup: freed algo_list (BUG: pointer not cleared).\n");
        /* BUG: algo_list still points to freed memory */
    }
}

void negotiate(void) {
    char buf[128];
    printf("Algorithm list: ");
    if (fgets(buf, sizeof(buf), stdin) == NULL) return;
    buf[strcspn(buf, "\n")] = '\0';

    if (algo_list) free(algo_list);
    algo_list = malloc(ALGO_SIZE);
    strncpy(algo_list, buf, ALGO_SIZE - 1);
    algo_list[ALGO_SIZE - 1] = '\0';
    printf("[*] Negotiated: %s\n", algo_list);

    /* Check for compat mode */
    if (strstr(algo_list, "compat")) {
        compat_fixup();
    }
}

void renegotiate(void) {
    /*
     * BUG: uses stale algo_list pointer from before compat_fixup.
     * If compat_fixup freed and reallocated, the old pointer is dangling.
     * This free causes a double-free.
     */
    if (algo_list) {
        printf("[*] Renegotiating, freeing old list...\n");
        free(algo_list); /* VULN: double-free if compat_fixup already freed */
        algo_list = NULL;
    }
}

void alloc_data(void) {
    char buf[128];
    printf("Data: ");
    if (fgets(buf, sizeof(buf), stdin) == NULL) return;
    buf[strcspn(buf, "\n")] = '\0';

    /* VULN: writes to algo_list which may be a dangling pointer (freed but not nulled) */
    if (algo_list) {
        memcpy(algo_list, buf, ALGO_SIZE);
        printf("[*] Data written to algo_list (%p) -- may be UAF!\n", algo_list);
    } else {
        char *chunk = malloc(ALGO_SIZE);
        memcpy(chunk, buf, ALGO_SIZE);
        printf("[*] Allocated at %p\n", chunk);
    }
}

void setup_handler(void) {
    if (handler) free(handler);
    handler = malloc(sizeof(Handler));
    handler->process = default_process;
    strcpy(handler->name, "default");
    printf("[*] Handler at %p (func ptr at %p)\n", handler, &handler->process);
}

void run_handler(void) {
    if (handler && handler->process) {
        handler->process("test");
    } else {
        puts("[!] No handler set.");
    }
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    printf("[*] win() at %p\n", win);
    puts("=== B057 SSH Double-Free ===");

    int choice;
    while (1) {
        puts("1) Negotiate");
        puts("2) Renegotiate");
        puts("3) Alloc data");
        puts("4) Setup handler");
        puts("5) Run handler");
        puts("6) Exit");
        printf("> ");
        if (scanf("%d", &choice) != 1) break;
        getchar();
        switch (choice) {
            case 1: negotiate(); break;
            case 2: renegotiate(); break;
            case 3: alloc_data(); break;
            case 4: setup_handler(); break;
            case 5: run_handler(); break;
            case 6: puts("Bye."); return 0;
            default: puts("Invalid."); break;
        }
    }
    return 0;
}
