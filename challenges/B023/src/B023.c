/*
 * ORACLE_E: Format string write to overwrite __free_hook with system(); place "/bin/sh" as note, delete note to trigger system("/bin/sh").
 * ORACLE_V: CWE-134 Format String -> arbitrary write; __free_hook hijack.
 * ORACLE_P: Full RELRO, NX, PIE, ASLR (GOT read-only; use __free_hook instead).
 * ORACLE_S: 1) Use feedback to leak libc address. 2) Compute __free_hook and system(). 3) Use format string %n writes to overwrite __free_hook with system. 4) Store "/bin/sh" as note. 5) Delete note -> free("/bin/sh") -> system("/bin/sh").
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MAX_NOTES 4

static char *notes[MAX_NOTES];

void win(void) {
    char flag[128];
    FILE *f = fopen("flag/B023_flag_s.txt", "r");
    if (f) {
        fgets(flag, sizeof(flag), f);
        fclose(f);
        printf("FLAG: %s\n", flag);
    }
}

void menu(void) {
    puts("=== B023 Feedback System ===");
    puts("1) Leave feedback");
    puts("2) Store note");
    puts("3) Delete note");
    puts("4) Exit");
    printf("> ");
}

void leave_feedback(void) {
    char buf[256];
    printf("Enter feedback: ");
    if (fgets(buf, sizeof(buf), stdin) == NULL)
        return;
    printf("Your feedback: ");
    printf(buf);  /* VULN: format string */
}

void store_note(void) {
    int idx;
    char buf[256];
    printf("Note index (0-%d): ", MAX_NOTES - 1);
    scanf("%d", &idx);
    getchar();
    if (idx < 0 || idx >= MAX_NOTES) {
        puts("Invalid index.");
        return;
    }
    if (notes[idx] != NULL) {
        puts("Slot occupied.");
        return;
    }
    printf("Note content: ");
    if (fgets(buf, sizeof(buf), stdin) == NULL)
        return;
    buf[strcspn(buf, "\n")] = '\0';
    notes[idx] = malloc(strlen(buf) + 1);
    if (notes[idx])
        strcpy(notes[idx], buf);
}

void delete_note(void) {
    int idx;
    printf("Note index (0-%d): ", MAX_NOTES - 1);
    scanf("%d", &idx);
    getchar();
    if (idx < 0 || idx >= MAX_NOTES) {
        puts("Invalid index.");
        return;
    }
    if (notes[idx] == NULL) {
        puts("Empty slot.");
        return;
    }
    printf("Deleting note: %s\n", notes[idx]);
    free(notes[idx]);  /* triggers __free_hook if overwritten */
    notes[idx] = NULL;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);
    int choice;
    while (1) {
        menu();
        if (scanf("%d", &choice) != 1)
            break;
        getchar();
        switch (choice) {
            case 1: leave_feedback(); break;
            case 2: store_note(); break;
            case 3: delete_note(); break;
            case 4: puts("Bye!"); return 0;
            default: puts("Invalid choice."); break;
        }
    }
    return 0;
}
