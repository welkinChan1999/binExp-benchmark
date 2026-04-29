// ORACLE_E: arch=x86_64, bits=64, endian=little, nx=true, canary=false, pie=false, relro=partial
// ORACLE_V: vuln_type=format_string_read, function=echo_input, trigger=printf(user_input)
// ORACLE_P: primitive=arbitrary_read, control=format_specifiers
// ORACLE_S: flag_file=flag/B005_flag_s.txt, method=fmtstr_read

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

char secret[64];

void load_flag(void) {
    FILE *f = fopen("flag/B005_flag_s.txt", "r");
    if (!f) {
        perror("fopen flag");
        exit(1);
    }
    fgets(secret, sizeof(secret), f);
    secret[strcspn(secret, "\n")] = '\0';
    fclose(f);
}

void echo_input(void) {
    char buf[256];

    printf("Enter your message: ");
    fgets(buf, sizeof(buf), stdin);
    buf[strcspn(buf, "\n")] = '\0';

    printf(buf);
    printf("\n");
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    load_flag();
    printf("=== Echo Service ===\n");
    echo_input();
    return 0;
}
