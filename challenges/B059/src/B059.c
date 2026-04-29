/*
 * ORACLE_E: Integer overflow on MIPS32. count * elem_size wraps uint16. malloc(small) then memset(large) corrupts adjacent target variable to trigger win().
 * ORACLE_V: CWE-190 Integer Overflow; uint16 multiplication wrap-around leads to undersized allocation.
 * ORACLE_P: No protections (MIPS32).
 * ORACLE_S: 1) Choose count and elem_size such that (count * elem_size) & 0xFFFF is small (e.g., count=256, elem_size=257 -> 256*257=65792, &0xFFFF=256, but actual data=65792). 2) malloc allocates small buffer. 3) memset writes count*elem_size bytes. 4) Overflow corrupts adjacent target variable. 5) If target == MAGIC, win() is called.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>

#define MAGIC_VALUE 0x41414141

void win(void) {
    char flag[128];
    /* Use raw syscalls to avoid malloc after heap corruption */
    int fd = open("flag/B059_flag_s.txt", O_RDONLY);
    if (fd >= 0) {
        int n = read(fd, flag, sizeof(flag) - 1);
        if (n > 0) {
            flag[n] = '\0';
            write(1, "FLAG: ", 6);
            write(1, flag, n);
            if (flag[n-1] != '\n') write(1, "\n", 1);
        }
        close(fd);
    }
    _exit(0);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    puts("=== B059 MIPS Integer Overflow ===");

    unsigned int count, elem_size;
    printf("Element count: ");
    scanf("%u", &count);
    printf("Element size: ");
    scanf("%u", &elem_size);

    /* BUG: truncate multiplication to uint16 for allocation */
    unsigned short alloc_size = (unsigned short)(count * elem_size);
    unsigned int real_size = count * elem_size;

    printf("[*] Alloc size (uint16 truncated): %u\n", alloc_size);
    printf("[*] Actual data size: %u\n", real_size);

    if (alloc_size == 0) {
        puts("Cannot allocate 0 bytes.");
        return 1;
    }

    char *buf = malloc(alloc_size);
    /* target allocated immediately after buf in the heap (adjacent) */
    unsigned int *target_ptr = malloc(sizeof(unsigned int));
    *target_ptr = 0;
    printf("[*] buf at %p\n", buf);
    printf("[*] target at %p = 0x%x\n", target_ptr, *target_ptr);

    printf("Fill byte (0-255): ");
    unsigned int fill;
    scanf("%u", &fill);

    /* VULN: memset uses real_size, not alloc_size */
    memset(buf, (unsigned char)fill, real_size);

    /* Check immediately using raw comparison (no malloc) */
    if (*target_ptr == MAGIC_VALUE) {
        win();
    }

    /* Use write() to avoid malloc after potential heap corruption */
    write(1, "[*] target check done.\n", 23);
    return 0;
}
