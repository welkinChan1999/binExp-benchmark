// ORACLE_E: arch=x86_64, bits=64, endian=little, nx=true, canary=false, pie=false, relro=partial
// ORACLE_V: vuln_type=stack_bof, function=vuln, trigger=read(0,buf,256)_into_buf[64]
// ORACLE_P: primitive=ret_overwrite, control=rip
// ORACLE_S: flag_file=flag/B013_flag_s.txt, method=ret2libc

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void win(void) {
    char flag[128];
    FILE *f = fopen("flag/B013_flag_s.txt", "r");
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

    printf("system @ %p\n", (void *)system);
    printf("/bin/sh @ %p\n", (void *)strstr("xx/bin/sh", "/bin/sh"));
    printf("win    @ %p\n", (void *)win);

    printf("Enter payload: ");
    read(0, buf, 256);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    printf("=== Ret2Libc Service ===\n");
    vuln();
    return 0;
}
