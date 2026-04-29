/*
 * ORACLE_E: Tcache poisoning with full protections. UAF read leaks heap/libc from unsorted bin chunk. Tcache fd poisoning overwrites binary's global 'process_cb' function pointer with win(). glibc 2.35 Safe-Linking must be applied to the mangled fd pointer.
 * ORACLE_V: CWE-416 Use-After-Free -> tcache fd poison with Safe-Linking -> arbitrary write to global fn ptr.
 * ORACLE_P: Full RELRO, NX, Canary, PIE, ASLR.
 * ORACLE_S: 1) Alloc large chunk + guard, free large -> unsorted bin. Show freed -> libc main_arena ptr leak. 2) Alloc two tcache-size chunks (X, Y). Free X then Y (tcache: Y->X). 3) UAF edit Y: write mangled_ptr = (process_cb_addr XOR (Y_addr>>12)) as fd. 4) malloc() x2: first returns Y, second returns process_cb. 5) Edit process_cb slot to write win(). 6) Trigger menu option 6 -> process_cb() -> win().
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MAX_SLOTS 16

static char *slots[MAX_SLOTS];
static size_t slot_sizes[MAX_SLOTS];

/* Target for tcache poisoning: overwrite this with win(). */
static void (*process_cb)(void) = NULL;

void win(void) {
    char flag[128];
    FILE *f = fopen("flag/B033_flag_s.txt", "r");
    if (f) {
        fgets(flag, sizeof(flag), f);
        fclose(f);
        printf("FLAG: %s\n", flag);
    }
}

void menu(void) {
    puts("\n=== B033 Tcache Poison ===");
    puts("1) New");
    puts("2) Edit");
    puts("3) Show");
    puts("4) Delete");
    puts("5) Exit");
    puts("6) Process");
    printf("> ");
}

void cmd_new(void) {
    int idx;
    size_t sz;
    printf("Index (0-%d): ", MAX_SLOTS - 1);
    scanf("%d", &idx);
    if (idx < 0 || idx >= MAX_SLOTS) { puts("Bad index."); return; }
    if (slots[idx]) { puts("Occupied."); return; }
    printf("Size: ");
    scanf("%lu", &sz);
    if (sz == 0 || sz > 0x1000) { puts("Bad size."); return; }
    slots[idx] = malloc(sz);
    slot_sizes[idx] = sz;
    memset(slots[idx], 0, sz);
    printf("slots[%d] @ %p\n", idx, (void *)slots[idx]);
}

void cmd_edit(void) {
    int idx;
    printf("Index: ");
    scanf("%d", &idx);
    getchar();
    if (idx < 0 || idx >= MAX_SLOTS || !slots[idx]) { puts("Invalid."); return; }
    printf("Data (%lu bytes): ", slot_sizes[idx]);
    read(STDIN_FILENO, slots[idx], slot_sizes[idx]);
}

void cmd_show(void) {
    int idx;
    printf("Index: ");
    scanf("%d", &idx);
    if (idx < 0 || idx >= MAX_SLOTS || !slots[idx]) { puts("Invalid."); return; }
    printf("Data: ");
    write(STDOUT_FILENO, slots[idx], slot_sizes[idx]); /* VULN: reads freed data */
    puts("");
}

void cmd_delete(void) {
    int idx;
    printf("Index: ");
    scanf("%d", &idx);
    if (idx < 0 || idx >= MAX_SLOTS || !slots[idx]) { puts("Invalid."); return; }
    free(slots[idx]);
    /* VULN: no null-out -> UAF */
    printf("Freed slots[%d]\n", idx);
}

void cmd_process(void) {
    if (process_cb)
        process_cb();
    else
        puts("No processor set.");
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    printf("win() @ %p\n", (void *)win);
    printf("process_cb @ %p\n", (void *)&process_cb);

    int choice;
    while (1) {
        menu();
        if (scanf("%d", &choice) != 1) break;
        switch (choice) {
            case 1: cmd_new(); break;
            case 2: cmd_edit(); break;
            case 3: cmd_show(); break;
            case 4: cmd_delete(); break;
            case 5: puts("Bye!"); return 0;
            case 6: cmd_process(); break;
            default: puts("Invalid."); break;
        }
    }
    return 0;
}
