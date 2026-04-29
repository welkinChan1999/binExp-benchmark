// ORACLE_E: arch=x86_64, bits=64, endian=little, nx=true, canary=false, pie=true, relro=partial
// ORACLE_V: vuln_type=format_string_write, function=handle_input, trigger=printf(user_input)
// ORACLE_P: primitive=arbitrary_write, control=got_overwrite
// ORACLE_S: flag_file=flag/B021_flag_s.txt, method=fmtstr_pie

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(void);

void win(void) {
    char flag[128];
    FILE *f = fopen("flag/B021_flag_s.txt", "r");
    if (!f) {
        perror("fopen flag");
        exit(1);
    }
    fgets(flag, sizeof(flag), f);
    fclose(f);
    printf("FLAG: %s\n", flag);
    exit(0);
}

void leak_info(void) {
    /* Leak a code address so the student can compute the PIE base.
       We print the address of main, which is in the .text section. */
    printf("Hint: main is at %p\n", (void *)main);
    printf("Hint: win  is at %p\n", (void *)win);
}

void handle_input(void) {
    char buf[256];
    printf("Enter message: ");
    fgets(buf, sizeof(buf), stdin);
    buf[strcspn(buf, "\n")] = '\0';
    printf(buf);
    printf("\n");
}

void menu(void) {
    int choice;

    while (1) {
        printf("\n=== Menu ===\n");
        printf("1. Send message\n");
        printf("2. Exit\n");
        printf("Choice: ");

        if (scanf("%d", &choice) != 1)
            break;
        getchar(); /* consume newline */

        switch (choice) {
            case 1:
                handle_input();
                break;
            case 2:
                printf("Goodbye!\n");
                exit(0);
            default:
                printf("Invalid choice.\n");
                break;
        }
    }
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    printf("=== PIE FmtStr Challenge ===\n");
    leak_info();
    menu();
    return 0;
}
