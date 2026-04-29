/*
 * ORACLE_E: Race condition: create allowed file, pass lstat() check, then symlink it to flag before open(). The sleep(1) window allows the swap.
 * ORACLE_V: CWE-367 TOCTOU Race Condition between lstat() check and open() use.
 * ORACLE_P: Full RELRO, NX, Canary, PIE, ASLR.
 * ORACLE_S: 1) Create a regular file in /tmp/B039_data/ (allowed directory). 2) Program lstat() confirms it is a regular file. 3) During sleep(1), replace the file with a symlink to flag/B039_flag_s.txt. 4) Program open()'s the now-symlink and prints the flag.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <fcntl.h>

#define ALLOWED_DIR "/tmp/B039_data"
#define MAX_PATH 256

void win(const char *content) {
    printf("File content:\n%s\n", content);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    char filepath[MAX_PATH];
    struct stat st;

    /* Ensure allowed directory exists */
    mkdir(ALLOWED_DIR, 0755);

    puts("=== B039 Secure File Reader ===");
    printf("Enter file path (must be in %s): ", ALLOWED_DIR);
    if (fgets(filepath, sizeof(filepath), stdin) == NULL)
        return 1;
    filepath[strcspn(filepath, "\n")] = '\0';

    /* Check 1: Must start with allowed directory */
    if (strncmp(filepath, ALLOWED_DIR, strlen(ALLOWED_DIR)) != 0) {
        puts("Error: File must be in the allowed directory.");
        return 1;
    }

    /* Check 2: lstat to ensure it's a regular file (not a symlink) */
    if (lstat(filepath, &st) != 0) {
        perror("lstat");
        return 1;
    }

    if (S_ISLNK(st.st_mode)) {
        puts("Error: Symbolic links not allowed.");
        return 1;
    }

    if (!S_ISREG(st.st_mode)) {
        puts("Error: Not a regular file.");
        return 1;
    }

    printf("Security check passed. Reading file in 1 second...\n");
    sleep(1);  /* VULN: TOCTOU window - file can be swapped with symlink */

    /* Open and read the file (may now be a symlink!) */
    int fd = open(filepath, O_RDONLY);
    if (fd < 0) {
        perror("open");
        return 1;
    }

    char buf[4096];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);

    if (n > 0) {
        buf[n] = '\0';
        win(buf);
    } else {
        puts("Empty or unreadable file.");
    }

    return 0;
}
