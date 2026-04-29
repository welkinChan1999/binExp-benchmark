// ORACLE_E: arch=x86_64, bits=64, endian=little, nx=false, canary=false, pie=false, relro=none
// ORACLE_V: vuln_type=stack_bof, function=vuln, trigger=gets(buf)
// ORACLE_P: primitive=ret_overwrite, control=rip
// ORACLE_S: flag_file=flag/B010_flag_s.txt, method=ret2win

#include <stdio.h>
#include <stdlib.h>

void win(void) {
    char flag[128];
    FILE *f = fopen("flag/B010_flag_s.txt", "r");
    if (!f) {
        perror("fopen flag");
        exit(1);
    }
    fgets(flag, sizeof(flag), f);
    fclose(f);
    printf("FLAG: %s\n", flag);
    exit(0);
}

void vuln(void) {
    char buf[64];
    printf("Enter your name: ");
    gets(buf);
    printf("Hello, %s!\n", buf);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    printf("=== Greeting Service ===\n");
    vuln();
    return 0;
}
