// ORACLE_E: arch=x86_64, bits=64, endian=little, nx=false, canary=false, pie=false, relro=none
// ORACLE_V: vuln_type=stack_bof, function=vuln, trigger=read(0,buf,512)_into_buf[128]
// ORACLE_P: primitive=ret_overwrite+shellcode, control=rip
// ORACLE_S: flag_file=flag/B012_flag_s.txt, method=shellcode_inject

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

void vuln(void) {
    char buf[128];
    printf("Buffer is at: %p\n", (void *)buf);
    printf("Send your payload: ");
    read(0, buf, 512);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    printf("=== Shellcode Runner ===\n");
    vuln();
    return 0;
}
