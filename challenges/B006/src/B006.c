// ORACLE_E: arch=x86_64, bits=64, endian=little, nx=true, canary=false, pie=false, relro=none
// ORACLE_V: vuln_type=uninit_memory_leak, function=leak_data, trigger=uninitialized_stack_buf
// ORACLE_P: primitive=info_leak, control=stack_reuse
// ORACLE_S: flag_file=flag/B006_flag_s.txt, method=uninit_mem_leak

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* This function writes the flag into a local buffer on the stack. */
void set_secret(void) {
    char buf[128];
    FILE *f = fopen("flag/B006_flag_s.txt", "r");
    if (!f) {
        perror("fopen flag");
        exit(1);
    }
    memset(buf, 0, sizeof(buf));
    fgets(buf, sizeof(buf), f);
    fclose(f);
    /* buf is not explicitly cleared before return; its contents remain on the stack frame. */
}

/* This function declares a local buffer of the same size without initializing it.
   Because it reuses the same stack frame area, the old contents leak. */
void leak_data(void) {
    char buf[128];
    /* Intentionally NOT initializing buf -- this is the vulnerability. */
    printf("Debug dump: ");
    for (int i = 0; i < 128; i++) {
        printf("%c", buf[i]);
    }
    printf("\n");
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    printf("=== Diagnostic Tool ===\n");
    set_secret();
    leak_data();
    return 0;
}
