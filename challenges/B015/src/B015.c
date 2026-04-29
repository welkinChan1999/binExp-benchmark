// ORACLE_E: arch=x86_64, bits=64, endian=little, nx=true, canary=false, pie=true, relro=partial
// ORACLE_V: vuln_type=stack_bof, function=vuln, trigger=read(0,buf,256)_into_buf[64]
// ORACLE_P: primitive=ret_overwrite, control=rip
// ORACLE_S: flag_file=flag/B015_flag_s.txt, method=pie_aslr_rop

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(void);

void win(void) {
    char flag[128];
    FILE *f = fopen("flag/B015_flag_s.txt", "r");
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

    /* Leak addresses so student can defeat PIE + ASLR */
    printf("puts   @ %p\n", (void *)puts);
    printf("system @ %p\n", (void *)system);
    printf("win    @ %p\n", (void *)win);
    printf("main   @ %p\n", (void *)main);

    printf("Enter payload: ");
    read(0, buf, 256);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    printf("=== PIE ROP Challenge ===\n");
    vuln();
    printf("Goodbye!\n");
    return 0;
}
