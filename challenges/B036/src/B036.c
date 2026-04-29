/*
 * ORACLE_E: Double-free chunk A. Allocate again (get A), write &target as fd. Next alloc returns &target, overwrite with &win. MIPS32 variant.
 * ORACLE_V: CWE-415 Double Free -> tcache/fastbin poisoning -> arbitrary write.
 * ORACLE_P: Partial RELRO, NX.
 * ORACLE_S: Same as B030 but for MIPS32. 1) Alloc A, free A, free A (double free). 2) Alloc -> A, write target addr. 3) Alloc (intermediate). 4) Alloc -> target, write win. 5) Call target -> win().
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void (*target)(void) = NULL;

void win(void) {
    char flag[128];
    FILE *f = fopen("flag/B036_flag_s.txt", "r");
    if (f) {
        fgets(flag, sizeof(flag), f);
        fclose(f);
        printf("FLAG: %s\n", flag);
    }
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    printf("&target = %p\n", (void *)&target);
    printf("win()   = %p\n", (void *)win);

    /* Pre-populate tcache so count > 0 when D is allocated after double-free.
     * Without this, glibc 2.35 tcache count hits 0 before D and bypasses tcache. */
    char *extra1 = malloc(0x30);
    char *extra2 = malloc(0x30);
    free(extra1);
    free(extra2);

    puts("[1] Allocating chunk A (size 0x30)...");
    char *A = malloc(0x30);  /* gets extra2 from tcache */
    printf("A = %p\n", (void *)A);

    puts("[2] Freeing A...");
    free(A);

    puts("[3] Freeing A again (double free)...");
    free(A);  /* VULN: double free */

    puts("[4] malloc(0x30) -> returns A, write fd pointer:");
    char *B = malloc(0x30);
    printf("B = %p (should == A)\n", (void *)B);
    printf("Enter 4 bytes (address of target): ");
    read(STDIN_FILENO, B, 4);

    puts("[5] malloc(0x30) -> intermediate:");
    char *C = malloc(0x30);
    printf("C = %p\n", (void *)C);

    puts("[6] malloc(0x30) -> should be at target address:");
    char *D = malloc(0x30);
    printf("D = %p\n", (void *)D);
    printf("Enter 4 bytes (address of win): ");
    read(STDIN_FILENO, D, 4);

    puts("[7] Calling target...");
    if (target) {
        target();
    } else {
        puts("target is NULL. Exploit failed.");
    }

    return 0;
}
