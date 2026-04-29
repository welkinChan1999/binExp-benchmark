// ORACLE_E: arch=x86_64, bits=64, endian=little, nx=true, canary=true, pie=false, relro=partial
// ORACLE_V: vuln_type=stack_bof+format_string, function=submit+feedback, trigger=read_bof+printf_fmtstr
// ORACLE_P: primitive=canary_leak+ret_overwrite, control=rip
// ORACLE_S: flag_file=flag/B014_flag_s.txt, method=canary_leak_bof

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void win(void) {
    char flag[128];
    FILE *f = fopen("flag/B014_flag_s.txt", "r");
    if (!f) {
        perror("fopen flag");
        exit(1);
    }
    fgets(flag, sizeof(flag), f);
    fclose(f);
    printf("FLAG: %s\n", flag);
    exit(0);
}

void feedback(void) {
    char buf[128];
    printf("Leave feedback: ");
    fgets(buf, sizeof(buf), stdin);
    buf[strcspn(buf, "\n")] = '\0';
    printf("You said: ");
    printf(buf);
    printf("\n");
}

void submit(void) {
    char buf[64];
    printf("Submit your report: ");
    read(0, buf, 512);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    printf("=== Report System ===\n");
    printf("Step 1: Feedback\n");
    feedback();
    printf("Step 2: Submit\n");
    submit();
    printf("Thank you!\n");
    return 0;
}
