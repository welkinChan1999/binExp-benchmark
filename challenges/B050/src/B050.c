/*
 * ORACLE_E: When invoked with argc==1 (via execve with argv={NULL}), the kernel
 * sets argv[0]=envp[0]. The program skips argv[0] and uses argv[n] where n starts
 * at 1, but argv[1]==envp[0] in this layout. Set envp[0] to "win" to trigger win().
 * ORACLE_V: CWE-125 Out-of-bounds Read (argv/envp overlap when argc==1 with empty argv); CVE-2021-4034 inspired.
 * ORACLE_P: NX, PIE.
 * ORACLE_S: 1) Write a small C wrapper that calls execve("./B050", {"x", NULL}, {"win", NULL}). 2) With argc==1, argv[1]==envp[0]=="win". 3) Plugin lookup matches "win" and calls win().
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void win(void) {
    char flag[128];
    FILE *f = fopen("flag/B050_flag_s.txt", "r");
    if (f) {
        fgets(flag, sizeof(flag), f);
        fclose(f);
        printf("FLAG: %s\n", flag);
    }
    exit(0);
}

void plugin_default(void) {
    puts("[plugin] default handler");
}

void plugin_info(void) {
    puts("[plugin] info handler");
}

typedef struct {
    const char *name;
    void (*func)(void);
} Plugin;

static Plugin plugins[] = {
    {"default", plugin_default},
    {"info",    plugin_info},
    {"win",     win},
    {NULL, NULL}
};

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    puts("=== B050 PkExec OOB Write ===");

    /*
     * BUG (CVE-2021-4034 style): walks argv starting from index 1,
     * skipping past NULL terminator without checking argc.
     * When argc == 1 (invoked via execve with argv={"x", NULL}),
     * argv[1] is NULL but argv[2] == envp[0] on the stack.
     * The loop increments n past the NULL, reading envp[0] as plugin name.
     */
    int n = 1;
    /* Skip NULL entries (simulates pkexec's path search logic) */
    while (n < 3 && argv[n] == NULL) n++;  /* VULN: walks past argv bounds */
    const char *plugin_name = (n < 3) ? argv[n] : NULL;

    if (plugin_name == NULL) {
        plugin_name = "default";
    }

    printf("[*] Loading plugin: %s\n", plugin_name);

    for (int i = 0; plugins[i].name != NULL; i++) {
        if (strcmp(plugins[i].name, plugin_name) == 0) {
            plugins[i].func();
            return 0;
        }
    }

    printf("[!] Unknown plugin: %s\n", plugin_name);
    return 1;
}
