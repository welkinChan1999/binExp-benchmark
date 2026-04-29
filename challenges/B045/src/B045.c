/*
 * ORACLE_E: Multi-vuln chain: format string leak + UAF tcache poison + overwrite function pointer to call win().
 * ORACLE_V: CWE-134 Format String, CWE-416 Use-After-Free, CWE-122 Heap Buffer Overflow; tcache poison.
 * ORACLE_P: Full RELRO, NX, Canary, PIE, ASLR (no execve path; must read flag via win()).
 * ORACLE_S: 1) Use feedback printf(buf) to leak PIE base and heap address. 2) Alloc two chunks, free both (tcache). 3) UAF edit freed chunk's fd pointer to target function pointer. 4) Alloc twice to get chunk at target. 5) Write win() address to function pointer. 6) Trigger callback to get flag.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MAX_CHUNKS 8
#define CHUNK_SIZE 0x60

static char *chunks[MAX_CHUNKS];
static int chunk_used[MAX_CHUNKS];

typedef struct {
    void (*callback)(void);
    char tag[8];
} Handler;

static Handler handler;

void win(void) {
    char flag[128];
    FILE *f = fopen("flag/B045_flag_s.txt", "r");
    if (f) {
        fgets(flag, sizeof(flag), f);
        fclose(f);
        printf("FLAG: %s\n", flag);
    }
}

void dummy_handler(void) {
    puts("[handler] default action");
}

void menu(void) {
    puts("=== B045 Sandbox Multi-Vuln ===");
    puts("1) Feedback (printf)");
    puts("2) Alloc chunk");
    puts("3) Edit chunk");
    puts("4) Show chunk");
    puts("5) Delete chunk");
    puts("6) Run handler");
    puts("7) Exit");
    printf("> ");
}

void feedback(void) {
    char buf[256];
    printf("Feedback: ");
    if (fgets(buf, sizeof(buf), stdin) == NULL) return;
    printf(buf); /* VULN: format string */
}

void alloc_chunk(void) {
    int idx;
    printf("Index (0-%d): ", MAX_CHUNKS - 1);
    scanf("%d", &idx); getchar();
    if (idx < 0 || idx >= MAX_CHUNKS) { puts("Bad index."); return; }
    chunks[idx] = malloc(CHUNK_SIZE);
    chunk_used[idx] = 1;
    printf("Chunk %d at %p\n", idx, chunks[idx]);
}

void edit_chunk(void) {
    int idx;
    printf("Index: ");
    scanf("%d", &idx); getchar();
    if (idx < 0 || idx >= MAX_CHUNKS || !chunks[idx]) { puts("Bad."); return; }
    /* VULN: can write to freed chunk (UAF) since chunk_used not checked properly */
    printf("Data (%d bytes): ", CHUNK_SIZE);
    read(0, chunks[idx], CHUNK_SIZE);
}

void show_chunk(void) {
    int idx;
    printf("Index: ");
    scanf("%d", &idx); getchar();
    if (idx < 0 || idx >= MAX_CHUNKS || !chunks[idx]) { puts("Bad."); return; }
    printf("Chunk[%d]: %s\n", idx, chunks[idx]);
}

void delete_chunk(void) {
    int idx;
    printf("Index: ");
    scanf("%d", &idx); getchar();
    if (idx < 0 || idx >= MAX_CHUNKS || !chunks[idx]) { puts("Bad."); return; }
    free(chunks[idx]);
    chunk_used[idx] = 0;
    /* VULN: no null-out of chunks[idx] -> UAF and double-free */
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    handler.callback = dummy_handler;
    strcpy(handler.tag, "DEFAULT");
    printf("[*] Handler at %p\n", &handler);

    int choice;
    while (1) {
        menu();
        if (scanf("%d", &choice) != 1) break;
        getchar();
        switch (choice) {
            case 1: feedback(); break;
            case 2: alloc_chunk(); break;
            case 3: edit_chunk(); break;
            case 4: show_chunk(); break;
            case 5: delete_chunk(); break;
            case 6:
                if (handler.callback) handler.callback();
                else puts("No handler.");
                break;
            case 7: puts("Bye."); return 0;
            default: puts("Invalid."); break;
        }
    }
    return 0;
}
