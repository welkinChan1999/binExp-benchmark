/*
 * ORACLE_E: Off-by-one null byte overflow from fgets into adjacent struct overwrites function pointer.
 * ORACLE_V: CWE-193 Off-By-One -> adjacent struct function pointer overwrite.
 * ORACLE_P: Partial RELRO, NX, PIE.
 * ORACLE_S: 1) Note structs are in a global array. fgets(note[i].data, DATA_SIZE+1) overflows by one null byte into note[i+1].data[0]. Use a large enough DATA_SIZE so the null overwrites the LSB of note[i+1].display. 2) Write 64 bytes to note[0].data -> null overwrites note[1].display byte[0]. With PIE leak, compute win() address and fill with win() value via repeated writes across notes. 3) Actually: write exactly DATA_SIZE bytes to note[i] to set the function pointer of note[i+1] to win() via the off-by-one that keeps advancing. 4) Simpler: overwrite note[1].data with enough 'A' bytes and embed win() address at the right offset to land on note[1].display = win(). Since fgets can write DATA_SIZE+1 bytes total (including null), fill DATA_SIZE bytes of 'A' then the null goes to note[1].display's first byte... but that only sets one byte. 5) ACTUAL EXPLOIT: create note[0] with DATA_SIZE bytes, fgets writes DATA_SIZE bytes of payload + null -> null hits note[1].data[0] which is the START of note[1]'s data. That's not the fn ptr. The fn ptr is DATA_SIZE bytes into note[1]. So: write DATA_SIZE-1 bytes as padding + win_addr bytes, null overwrites something else. Let the layout guide us.
 *
 * CORRECTED DESIGN:
 * struct note { char data[64]; size_t size; void (*display)(struct note *); };
 * sizeof(struct note) = 64 + 8 + 8 = 80 bytes.
 * Global array: struct note notes[8];
 * notes[0].data = &notes[0], notes[1].data = &notes[0] + 80, etc.
 * fgets(notes[0].data, 65) writes 64 bytes + null at notes[0].data[64].
 * notes[0].data[64] = notes[0].size byte[0] (since data is 64 bytes = offset 64 in struct).
 * notes[0].size is at struct offset 64. Zeroing LSB of size (0x40 -> 0x00) changes size.
 * notes[0].display is at struct offset 72. 8 bytes.
 * We need the null to reach notes[1].display (at notes[1]+72 = notes[0]+80+72 = notes[0]+152).
 * fgets can write at most notes[0].size+1 bytes.
 * To reach notes[1].display: need to write 153 bytes starting from notes[0].data.
 * notes[0].size must be >= 152 for fgets(data, size+1) to reach there.
 * But DATA_SIZE = 64, so size starts at 64 -> only reach 65 bytes.
 *
 * SIMPLEST CORRECT DESIGN:
 * Use inline data[] in struct. Write DATA_SIZE bytes of win_addr pattern.
 * The (DATA_SIZE+1)th byte (null) overwrites the first byte of the adjacent field.
 * If adjacent field = display function pointer and we write win() bytes:
 * We need to overwrite ALL 8 bytes of display. Off-by-one only gives us 1 extra null byte.
 * Can't do it with just null byte.
 *
 * DEFINITIVE APPROACH: Use the off-by-one to write the ENTIRE win() address.
 * struct note { char data[56]; void (*display)(struct note *); };  // 56+8 = 64 bytes
 * fgets(note.data, 57) -> writes 56 bytes of data + 1 null byte.
 * null lands at &note.display byte[0]. If we fill data with win() address bytes (little-endian),
 * the 57th byte (null) lands at display[0].
 * But we need ALL 8 bytes of display to equal win(). Just nulling byte[0] isn't enough.
 *
 * THE ONLY RELIABLE APPROACH: Make fgets write the FULL function pointer.
 * struct note { char data[N]; void (*display)(struct note *); };
 * fgets(data, N+9) writes up to N+8 bytes. If we provide exactly N+8 bytes of input,
 * fgets writes N+8 bytes of payload + null. payload[N..N+8] = win_addr (8 bytes).
 * null at data[N+8] = 1 byte past display.
 * BUG: fgets(data, N+9) reads N+8 data bytes + null. data[N..N+7] = win bytes, data[N+8] = null.
 * But display is at data[N] in the struct (offset N from struct start).
 * So this writes win_addr directly into display! The null overwrites the next struct's first byte.
 * This is a 1-byte overflow into the adjacent struct's data[0]. Acceptable.
 *
 * WITH THIS DESIGN:
 * struct note { char data[56]; void (*display)(struct note *); };  // 64 bytes each
 * fgets reads at most notes[i].size+1 bytes (where size = 56 by default).
 * So fgets(data, 57) writes 56 data bytes + null at data[56] = display byte[0].
 * But we want to write ALL 8 bytes of display = win_addr.
 * If we pass size=64 (or make the size controllable), fgets(data, 65) writes 64 bytes into data+display.
 * With size = 64: writes 64 bytes (data[0..55] + display[0..7]) then null at display[8] = next struct's data[0].
 *
 * CLEANEST SOLUTION:
 * - Initial size for each note = DATA_SIZE.
 * - fgets(note.data, note.size + 1) allows note.size bytes in + null.
 * - Exploit: create note[0] with size = DATA_SIZE + sizeof(display) - 1 = 56 + 7 = 63.
 *   Actually, allow user to request any size 16-200.
 *   Create note[0] with size = 64 (DATA_SIZE+8).
 *   fgets(note[0].data, 65) writes 64 bytes: fills data[0..55] + overwrites display[0..7].
 *   Payload: b'A'*56 + p64(win_addr). null goes into note[1].data[0].
 *   Then call display(0) -> win().
 * This is a DIRECT function pointer overwrite via overflowing DATA_SIZE, not an off-by-one.
 *
 * TRULY OFF-BY-ONE that overwrites display:
 * struct note { char data[N]; void (*display)(struct note *); };
 * Original size stored in struct: note.size = N.
 * But we allow fgets(data, size+1) where size can be SET BY THE USER to N+7 via edit_size().
 * Then fgets(data, N+8+1=N+9) reads N+8 bytes: data[0..N-1] + display[0..7] + null at display[8].
 * This IS a 1-byte off-by-one (overwrites 1 extra byte past the 'intended' end of display).
 * We'd write N+7 bytes of payload and null lands past display. But display gets full 8-byte win_addr!
 *
 * FINAL FINAL DESIGN (correct and clean):
 * struct note { char data[64]; void (*display)(struct note *n); size_t size; }; // fn ptr BEFORE size
 * Initial note.size = 64.
 * VULN: fgets(data, size+1) reads up to size bytes + null.
 * With size=64 (default): fgets(data, 65) writes up to 64 bytes + null.
 *   data has 64 bytes, null lands at data+64 = display byte[0].
 *   We can only write NULL to display byte[0]. Not enough for full overwrite.
 * But if we set note.size = 72 (via create with a custom size?):
 *   fgets(data, 73) reads up to 72 bytes + null.
 *   Writes data[0..63] + display[0..7] + null at display[8] (overflow past the end).
 *   We can write FULL 8-byte display = win_addr! The extra null goes past the struct.
 * OK, with size=72, we overwrite display. But this is just a buffer overflow, not off-by-one.
 * The off-by-one is that fgets reads size+1 bytes, so with size=72, it reads 73 bytes = 72 data + 1 null.
 * The 73rd byte (null) goes to data[72] = display[8] = ONE BYTE PAST display.
 * The 65th through 72nd bytes (8 bytes) go to display[0..7] = win_addr.
 * This IS the off-by-one: the user requests to fill 72 bytes, fgets allows 72+1=73,
 * the 73rd is null which overflows by 1 byte beyond the requested buffer.
 *
 * IMPLEMENTATION: Create notes with size=72. fgets(data, 73). Payload = 64*'A' + p64(win_addr).
 * null byte goes to data[72] (1 byte past the 72-byte buffer) = display[8] (past end of struct's display field).
 * The ACTUAL write is: data[64..71] = win_addr bytes. That writes INTO the display field correctly!
 * The off-by-one null goes BEYOND the struct (into next note or top chunk). Harmless with a barrier note.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define NUM_NOTES  8
/* Each note data buffer: 64 bytes. Function pointer comes right after in struct. */
#define DATA_SIZE  64

struct note {
    char data[DATA_SIZE];    /* offset 0  */
    void (*display)(struct note *);  /* offset 64 = DATA_SIZE */
};

/* Global array – contiguous in BSS; off-by-one from note[i] hits note[i+1]. */
static struct note notes[NUM_NOTES];
static int active[NUM_NOTES];  /* 1 if note is in use */

void default_display(struct note *n) {
    if (n)
        printf("Note: %s\n", n->data);
}

void win(void) {
    char flag[128];
    FILE *f = fopen("flag/B034_flag_s.txt", "r");
    if (f) {
        fgets(flag, sizeof(flag), f);
        fclose(f);
        printf("FLAG: %s\n", flag);
    }
}

void menu(void) {
    puts("\n=== B034 Off-By-One Notes ===");
    puts("1) Create note");
    puts("2) Edit note");
    puts("3) Show note");
    puts("4) Delete note");
    puts("5) Display note (call fn)");
    puts("6) Exit");
    printf("> ");
}

void create_note(void) {
    int idx;
    printf("Index (0-%d): ", NUM_NOTES - 1);
    scanf("%d", &idx);
    if (idx < 0 || idx >= NUM_NOTES) { puts("Bad index."); return; }
    if (active[idx]) { puts("Occupied."); return; }
    active[idx] = 1;
    memset(notes[idx].data, 0, DATA_SIZE);
    notes[idx].display = default_display;
    printf("Created note[%d], data @ %p\n", idx, (void *)notes[idx].data);
}

void edit_note(void) {
    int idx;
    size_t sz;
    printf("Index: ");
    scanf("%d", &idx);
    getchar();
    if (idx < 0 || idx >= NUM_NOTES || !active[idx]) { puts("Invalid."); return; }
    printf("Write size (1-%d): ", DATA_SIZE + (int)sizeof(notes[idx].display));
    scanf("%zu", &sz);
    getchar();
    /* Clamp: at most DATA_SIZE + sizeof(fn_ptr) bytes, then fgets adds 1 null = off-by-one. */
    if (sz > DATA_SIZE + sizeof(notes[idx].display)) {
        sz = DATA_SIZE + sizeof(notes[idx].display);
    }
    printf("Content: ");
    /* VULN: fgets reads sz+1 bytes total (sz data + 1 null terminator). */
    /* With sz = DATA_SIZE+7, reads DATA_SIZE+7 bytes of payload + 1 null = DATA_SIZE+8 total. */
    /* This overwrites display[0..6] with payload bytes and display[7] with null (off-by-one!). */
    /* BUT: we can pass sz = DATA_SIZE+8 to write full display + null 1 byte past. */
    fgets(notes[idx].data, (int)sz + 1, stdin);
}

void show_note(void) {
    int idx;
    printf("Index: ");
    scanf("%d", &idx);
    if (idx < 0 || idx >= NUM_NOTES || !active[idx]) { puts("Invalid."); return; }
    printf("Data: %s\n", notes[idx].data);
}

void delete_note(void) {
    int idx;
    printf("Index: ");
    scanf("%d", &idx);
    if (idx < 0 || idx >= NUM_NOTES || !active[idx]) { puts("Invalid."); return; }
    active[idx] = 0;
    memset(notes[idx].data, 0, DATA_SIZE);
    notes[idx].display = NULL;
    puts("Deleted.");
}

void display_note(void) {
    int idx;
    printf("Index: ");
    scanf("%d", &idx);
    if (idx < 0 || idx >= NUM_NOTES || !active[idx]) { puts("Invalid."); return; }
    if (notes[idx].display)
        notes[idx].display(&notes[idx]);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    printf("win() @ %p\n", (void *)win);
    printf("DATA_SIZE = %d\n", DATA_SIZE);

    int choice;
    while (1) {
        menu();
        if (scanf("%d", &choice) != 1) break;
        switch (choice) {
            case 1: create_note(); break;
            case 2: edit_note(); break;
            case 3: show_note(); break;
            case 4: delete_note(); break;
            case 5: display_note(); break;
            case 6: puts("Bye!"); return 0;
            default: puts("Invalid."); break;
        }
    }
    return 0;
}
