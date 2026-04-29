/*
 * ORACLE_E: TOCTOU race condition on MIPS32. Program checks file with lstat (must be regular file), sleeps, then opens and reads. Race window allows symlink swap to flag file.
 * ORACLE_V: CWE-367 TOCTOU Race Condition; time gap between check and use allows symlink substitution.
 * ORACLE_P: NX, Partial RELRO (MIPS32).
 * ORACLE_S: 1) Create a regular file (e.g., /tmp/safe.txt). 2) Run program with that filename. 3) During the 2-second sleep, replace the file with a symlink to flag/B060_flag_s.txt. 4) Program opens the symlink and reads the flag.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

void read_file(const char *path) {
    struct stat st;

    printf("[*] Checking file: %s\n", path);

    /* CHECK: verify file is a regular file (not symlink) */
    if (lstat(path, &st) != 0) {
        perror("lstat");
        return;
    }

    if (S_ISLNK(st.st_mode)) {
        puts("[!] Symlinks not allowed!");
        return;
    }

    if (!S_ISREG(st.st_mode)) {
        puts("[!] Not a regular file!");
        return;
    }

    printf("[*] File check passed. Reading in 2 seconds...\n");

    /* VULN: sleep creates race window for TOCTOU */
    sleep(2);

    /* USE: open and read the file (may now be a symlink) */
    FILE *f = fopen(path, "r");
    if (!f) {
        perror("fopen");
        return;
    }

    char buf[256];
    printf("[*] File contents:\n");
    while (fgets(buf, sizeof(buf), f) != NULL) {
        printf("%s", buf);
    }
    fclose(f);
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    puts("=== B060 MIPS TOCTOU ===");

    if (argc < 2) {
        char path[256];
        printf("File path: ");
        if (fgets(path, sizeof(path), stdin) == NULL) return 1;
        path[strcspn(path, "\n")] = '\0';
        read_file(path);
    } else {
        read_file(argv[1]);
    }

    return 0;
}
