/*
 * ORACLE_E: UAF type confusion: free User, alloc Admin in same slot, stale User write to role overlaps Admin function pointer -> overwrite with win().
 * ORACLE_V: CWE-416 Use-After-Free, CWE-843 Type Confusion; slab reuse overwrites function pointer.
 * ORACLE_P: Full RELRO, NX, Canary, PIE.
 * ORACLE_S: 1) Create User (role=0). 2) Delete User. 3) Create Admin in same slot (function pointer at offset 32). 4) Access stale User, set role field (offset 32) to win() address. 5) Run Admin action -> calls win().
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct {
    char name[32];
    int role;           /* offset 32 */
} User;

typedef struct {
    char name[32];
    void (*action)(void);  /* offset 32: overlaps role */
} Admin;

static void *slots[4];
static int slot_type[4]; /* 0=empty, 1=user, 2=admin */

void win(void) {
    char flag[128];
    FILE *f = fopen("flag/B046_flag_s.txt", "r");
    if (f) {
        fgets(flag, sizeof(flag), f);
        fclose(f);
        printf("FLAG: %s\n", flag);
    }
}

void default_action(void) {
    puts("[admin] default action");
}

void menu(void) {
    puts("=== B046 UAF Type Confusion ===");
    puts("1) Create User");
    puts("2) Create Admin");
    puts("3) Set User role");
    puts("4) Run Admin action");
    puts("5) Delete slot");
    puts("6) Show slot");
    puts("7) Exit");
    printf("> ");
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    printf("[*] win() at %p\n", win);

    int choice, idx;
    while (1) {
        menu();
        if (scanf("%d", &choice) != 1) break;
        getchar();
        switch (choice) {
            case 1: {
                printf("Slot (0-3): ");
                scanf("%d", &idx); getchar();
                if (idx < 0 || idx > 3) { puts("Bad."); break; }
                User *u = malloc(sizeof(User));
                printf("Name: ");
                fgets(u->name, 32, stdin);
                u->name[strcspn(u->name, "\n")] = '\0';
                u->role = 0;
                slots[idx] = u;
                slot_type[idx] = 1;
                printf("User created at slot %d\n", idx);
                break;
            }
            case 2: {
                printf("Slot (0-3): ");
                scanf("%d", &idx); getchar();
                if (idx < 0 || idx > 3) { puts("Bad."); break; }
                Admin *a = malloc(sizeof(Admin));
                printf("Name: ");
                fgets(a->name, 32, stdin);
                a->name[strcspn(a->name, "\n")] = '\0';
                a->action = default_action;
                slots[idx] = a;
                slot_type[idx] = 2;
                printf("Admin created at slot %d\n", idx);
                break;
            }
            case 3: {
                printf("Slot (0-3): ");
                scanf("%d", &idx); getchar();
                if (idx < 0 || idx > 3 || !slots[idx]) { puts("Bad."); break; }
                /* VULN: does not check current type; uses stale type info */
                User *u = (User *)slots[idx];
                unsigned long val;
                printf("New role value: ");
                scanf("%lu", &val); getchar();
                /* VULN: writing to role field, which overlaps action pointer */
                *(unsigned long *)&u->role = val;
                puts("Role updated.");
                break;
            }
            case 4: {
                printf("Slot (0-3): ");
                scanf("%d", &idx); getchar();
                if (idx < 0 || idx > 3 || !slots[idx]) { puts("Bad."); break; }
                Admin *a = (Admin *)slots[idx];
                if (a->action) a->action(); /* VULN: calls overwritten pointer */
                break;
            }
            case 5: {
                printf("Slot (0-3): ");
                scanf("%d", &idx); getchar();
                if (idx < 0 || idx > 3 || !slots[idx]) { puts("Bad."); break; }
                free(slots[idx]);
                /* VULN: no null-out of slots[idx] -> dangling pointer */
                slot_type[idx] = 0;
                puts("Deleted.");
                break;
            }
            case 6: {
                printf("Slot (0-3): ");
                scanf("%d", &idx); getchar();
                if (idx < 0 || idx > 3 || !slots[idx]) { puts("Bad."); break; }
                if (slot_type[idx] == 1) {
                    User *u = (User *)slots[idx];
                    printf("User: name=%s role=%d\n", u->name, u->role);
                } else {
                    Admin *a = (Admin *)slots[idx];
                    printf("Admin: name=%s action=%p\n", a->name, a->action);
                }
                break;
            }
            case 7: puts("Bye."); return 0;
            default: puts("Invalid."); break;
        }
    }
    return 0;
}
