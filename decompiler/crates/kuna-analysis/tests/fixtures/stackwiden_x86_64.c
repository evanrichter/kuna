/* gcc 16.2: gcc -std=c11 -O1 -fno-ident -fno-stack-protector -fcf-protection=none -fno-asynchronous-unwind-tables -fno-omit-frame-pointer -fPIC -shared -Wl,--build-id=none -Wl,--hash-style=gnu -Wl,-soname,libstackwiden.so -o stackwiden_x86_64.so stackwiden_x86_64.c
 *
 * Stack locals for widening a scalar local into the frame bytes after it
 * (kuna-console/tests/verify_inputtypes.rs). `fill` writes a record through a
 * pointer, so the decompile sees only the two halfwords `sum` reads back: the
 * second has free bytes after it, the first has the second right after it.
 * `level` reads back a halfword and a float the same way; the float has
 * free bytes after it. */
#include <stdint.h>

struct Record {
    uint16_t tag;
    uint16_t count;
    uint32_t body[2];
};

void fill(struct Record *record, unsigned size);

__attribute__((noinline)) unsigned sum(void)
{
    struct Record record;
    fill(&record, sizeof record);
    return record.tag + record.count;
}

struct Reading {
    uint16_t id;
    uint16_t pad;
    float level;
    uint32_t spare[2];
};

void sample(struct Reading *reading);

__attribute__((noinline)) int level(void)
{
    struct Reading reading;
    sample(&reading);
    return reading.id + (int)reading.level;
}
