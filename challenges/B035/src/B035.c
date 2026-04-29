/*
 * ORACLE_E: Create chunk, delete (no null-out), edit (overwrite freed chunk's fn ptr with &win), trigger (call dangling ptr -> win()). x86 variant.
 * ORACLE_V: CWE-416 Use-After-Free -> function pointer hijack.
 * ORACLE_P: Partial RELRO, NX.
 * ORACLE_S: Same as B029 but for x86. 1) Create. 2) Delete (no null). 3) Edit (same size alloc, write win address). 4) Trigger -> dangling ptr calls win().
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
    FILE *f = fopen("flag/B035_flag_s.txt", "r");
    if (f) {
        fgets(flag, sizeof(flag), f);
        fclose(f);
        printf("FLAG: %s\n", flag);
    }
}

void menu(void) {
    puts("\n=== B035 UAF (x86) ===");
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
        case 1:
            if (g_chunk) { puts("Already created."); break; }
            g_chunk = (struct chunk *)malloc(sizeof(struct chunk));
            memset(g_chunk->name, 0, 24);
            g_chunk->print_func = default_print;
            printf("Created chunk @ %p\n", (void *)g_chunk);
            break;
        case 2:
            if (!g_chunk) { puts("Nothing to delete."); break; }
            free(g_chunk);
            puts("Deleted (pointer not cleared).");
            break;
        case 3: {
            struct chunk *tmp = (struct chunk *)malloc(sizeof(struct chunk));
            printf("New alloc @ %p\n", (void *)tmp);
            printf("Enter data (%lu bytes): ", (unsigned long)sizeof(struct chunk));
            read(STDIN_FILENO, (char *)tmp, sizeof(struct chunk));
            break;
        }
        case 4:
            if (!g_chunk) { puts("No chunk."); break; }
            puts("Calling print_func...");
            g_chunk->print_func();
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
