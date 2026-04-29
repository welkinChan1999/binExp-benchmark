/*
 * ORACLE_E: Create chunk, delete (no null-out), edit (overwrite freed chunk's fn ptr with &win), trigger (call dangling ptr -> win()).
 * ORACLE_V: CWE-416 Use-After-Free -> function pointer hijack.
 * ORACLE_P: Partial RELRO, NX.
 * ORACLE_S: 1) Create -> malloc + assign fn ptr. 2) Delete -> free (pointer not nulled). 3) Edit -> malloc same size, write win() address. 4) Trigger -> dangling pointer calls overwritten fn ptr -> win().
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct chunk {
    char name[24];
    void (*print_func)(void);
};

static struct chunk *g_chunk = NULL;

void default_print(void) {
    puts("Hello from default_print!");
}

void win(void) {
    char flag[128];
    FILE *f = fopen("flag/B029_flag_s.txt", "r");
    if (f) {
        fgets(flag, sizeof(flag), f);
        fclose(f);
        printf("FLAG: %s\n", flag);
    }
}

void menu(void) {
    puts("\n=== B029 UAF Demo ===");
    puts("1) Create");
    puts("2) Delete");
    puts("3) Edit (re-fill)");
    puts("4) Trigger");
    puts("5) Exit");
    printf("> ");
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    printf("win() @ %p\n", (void *)win);
    int choice;
    while (1) {
        menu();
        if (scanf("%d", &choice) != 1) break;
        getchar();
        switch (choice) {
        case 1: /* Create */
            if (g_chunk) { puts("Already created."); break; }
            g_chunk = (struct chunk *)malloc(sizeof(struct chunk));
            memset(g_chunk->name, 0, 24);
            g_chunk->print_func = default_print;
            printf("Created chunk @ %p\n", (void *)g_chunk);
            break;
        case 2: /* Delete - VULN: no null-out */
            if (!g_chunk) { puts("Nothing to delete."); break; }
            free(g_chunk);
            puts("Deleted (but pointer not cleared).");
            break;
        case 3: { /* Edit - allocate same size, user writes content */
            struct chunk *tmp = (struct chunk *)malloc(sizeof(struct chunk));
            printf("New alloc @ %p\n", (void *)tmp);
            printf("Enter data (%lu bytes): ", sizeof(struct chunk));
            read(STDIN_FILENO, (char *)tmp, sizeof(struct chunk));
            break;
        }
        case 4: /* Trigger */
            if (!g_chunk) { puts("No chunk."); break; }
            puts("Calling print_func on chunk...");
            g_chunk->print_func();  /* UAF: may call overwritten ptr */
            break;
        case 5:
            puts("Bye!");
            return 0;
        default:
            puts("Invalid.");
        }
    }
    return 0;
}
