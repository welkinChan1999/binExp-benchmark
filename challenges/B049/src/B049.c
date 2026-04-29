/*
 * ORACLE_E: Heap overflow via backslash-escape miscalculation (Baron Samedit inspired). Trailing backslash causes off-by-N heap overflow, corrupting adjacent struct's function pointer to win().
 * ORACLE_V: CWE-122 Heap Buffer Overflow; integer miscalculation in escape processing leads to undersized allocation.
 * ORACLE_P: NX, Partial RELRO.
 * ORACLE_S: 1) Send command starting with backslash sequences. 2) calc_escaped_size returns 0 for a leading backslash escape (the escape byte itself is not counted), but copy_escaped copies the full raw input verbatim. 3) This creates an allocation of 1 byte while copy writes len(input) bytes, overflowing into the adjacent CmdResult struct. 4) Position win() address at the correct offset to overwrite the function pointer. 5) Trigger handler to call win().
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct {
    char data[64];
    void (*handler)(void);
} CmdResult;

void win(void) {
    char flag[128];
    FILE *f = fopen("flag/B049_flag_s.txt", "r");
    if (f) {
        fgets(flag, sizeof(flag), f);
        fclose(f);
        printf("FLAG: %s\n", flag);
    }
}

void default_handler(void) {
    puts("[*] Command processed successfully.");
}

/*
 * Calculates needed buffer size for escape processing.
 * BUG: when input starts with '\\', the function returns 0 because the leading
 * backslash resets the size counter. Only chars AFTER the first backslash run
 * are counted. A specially crafted input with a leading backslash block causes
 * calc_escaped_size to return 0, leading to a 1-byte allocation.
 * copy_escaped, however, copies the raw unprocessed input verbatim, causing
 * a massive heap overflow proportional to the input length.
 */
size_t calc_escaped_size(const char *input) {
    size_t size = 0;
    size_t i = 0;
    size_t len = strlen(input);
    while (i < len) {
        if (input[i] == '\\') {
            /* BUG: when we see a backslash, reset size (treats it as a new command section)
             * instead of incrementing. This causes massive undercount for inputs with
             * many leading backslashes. */
            size = 0;
            i++;
        } else {
            size++;
            i++;
        }
    }
    return size;
}

/* Supposed to process escape sequences, but actually copies the raw input verbatim,
 * writing all strlen(input) bytes regardless of what calc_escaped_size computed. */
void copy_escaped(char *dst, const char *input) {
    size_t len = strlen(input);
    /* BUG: copies full raw input without escape processing */
    memcpy(dst, input, len);
    dst[len] = '\0';
}

void process_command(const char *input) {
    size_t needed = calc_escaped_size(input);
    /* Allocate parsed buffer -- undersized due to bug */
    char *parsed = malloc(needed + 1);

    /* Adjacent allocation: result struct right after parsed buffer */
    CmdResult *result = malloc(sizeof(CmdResult));
    result->handler = default_handler;
    memset(result->data, 0, sizeof(result->data));

    printf("[*] Allocated parsed buf (%zu bytes) at %p\n", needed + 1, parsed);
    printf("[*] CmdResult at %p (handler at %p)\n", result, &result->handler);

    /* VULN: copies strlen(input) bytes into a buffer of only needed+1 bytes */
    copy_escaped(parsed, input);

    printf("[*] Parsed command: %s\n", parsed);
    printf("[*] Running handler...\n");
    result->handler();

    free(parsed);
    free(result);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    printf("[*] win() at %p\n", win);
    puts("=== B049 Sudo Heap Overflow ===");
    puts("Enter command (backslash-escape processing):");

    char input[512];
    printf("> ");
    if (fgets(input, sizeof(input), stdin) == NULL) return 1;
    input[strcspn(input, "\n")] = '\0';

    process_command(input);
    return 0;
}
