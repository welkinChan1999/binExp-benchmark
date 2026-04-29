/*
 * ORACLE_E: UAF with full protections. Leak heap/libc via show on freed unsorted-bin chunk (demonstrates libc leak technique). Then use tcache fd poisoning to overwrite the binary's global 'action_cb' function pointer with win(). Trigger via menu.
 * ORACLE_V: CWE-416 Use-After-Free -> tcache fd poison -> arbitrary write to global fn ptr.
 * ORACLE_P: Full RELRO, NX, PIE, ASLR.
 * ORACLE_S: 1) Create large chunk (>0x410) + guard chunk. Free large chunk -> unsorted bin. 2) Show freed chunk -> leak first 8 bytes = main_arena ptr = libc leak. 3) Allocate two tcache-size chunks (X, Y). Free X then Y (tcache: Y->X). 4) UAF edit Y to poison fd: write mangled (action_cb_addr XOR (Y_addr>>12)) into Y's fd. 5) malloc() twice: first returns Y, second returns action_cb location. 6) Edit to write win() there. 7) Trigger action (menu option 6) -> action_cb() -> win().
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MAX_CHUNKS 16

static char *chunks[MAX_CHUNKS];
static size_t chunk_sizes[MAX_CHUNKS];

/* Global callback: overwrite with win() via tcache poison. */
static void (*action_cb)(void) = NULL;

void win(void) {
    char flag[128];
    FILE *f = fopen("flag/B031_flag_s.txt", "r");
    if (f) {
        fgets(flag, sizeof(flag), f);
        fclose(f);
        printf("FLAG: %s\n", flag);
    }
}

void menu(void) {
    puts("\n=== B031 Chunk Manager ===");
    puts("1) New chunk");
    puts("2) Edit chunk");
    puts("3) Show chunk");
    puts("4) Delete chunk");
    puts("5) Exit");
    puts("6) Run action");
    printf("> ");
}

void new_chunk(void) {
    int idx;
    size_t sz;
    printf("Index (0-%d): ", MAX_CHUNKS - 1);
    scanf("%d", &idx);
    if (idx < 0 || idx >= MAX_CHUNKS) { puts("Bad index."); return; }
    if (chunks[idx]) { puts("Slot used."); return; }
    printf("Size: ");
    scanf("%lu", &sz);
    chunks[idx] = malloc(sz);
    chunk_sizes[idx] = sz;
    if (chunks[idx])
        memset(chunks[idx], 0, sz);
    printf("Allocated chunk[%d] @ %p (size %lu)\n", idx, (void *)chunks[idx], sz);
}

void edit_chunk(void) {
    int idx;
    printf("Index: ");
    scanf("%d", &idx);
    getchar();
    if (idx < 0 || idx >= MAX_CHUNKS) { puts("Bad index."); return; }
    if (!chunks[idx]) { puts("Empty."); return; }
    printf("Data (%lu bytes): ", chunk_sizes[idx]);
    read(STDIN_FILENO, chunks[idx], chunk_sizes[idx]);
}

void show_chunk(void) {
    int idx;
    printf("Index: ");
    scanf("%d", &idx);
    if (idx < 0 || idx >= MAX_CHUNKS) { puts("Bad index."); return; }
    if (!chunks[idx]) { puts("Empty."); return; }
    printf("chunk[%d] = ", idx);
    write(STDOUT_FILENO, chunks[idx], chunk_sizes[idx]);  /* VULN: shows freed data */
    puts("");
}

void delete_chunk(void) {
    int idx;
    printf("Index: ");
    scanf("%d", &idx);
    if (idx < 0 || idx >= MAX_CHUNKS) { puts("Bad index."); return; }
    if (!chunks[idx]) { puts("Empty."); return; }
    free(chunks[idx]);
    /* VULN: no null-out of chunks[idx] -> UAF */
    printf("Freed chunk[%d]\n", idx);
}

void run_action(void) {
    if (action_cb)
        action_cb();
    else
        puts("No action set.");
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    printf("win() @ %p\n", (void *)win);
    printf("action_cb @ %p\n", (void *)&action_cb);

    int choice;
    while (1) {
        menu();
        if (scanf("%d", &choice) != 1) break;
        switch (choice) {
            case 1: new_chunk(); break;
            case 2: edit_chunk(); break;
            case 3: show_chunk(); break;
            case 4: delete_chunk(); break;
            case 5: puts("Bye!"); return 0;
            case 6: run_action(); break;
            default: puts("Invalid."); break;
        }
    }
    return 0;
}
