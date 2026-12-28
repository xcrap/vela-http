// Handles are checked against bounded, per-service tables. Never expose an fd
// or a pointer to a Vela program. All registry changes run on the caller.
#include <stdatomic.h>

// Only return this pair to a checked Blob result. Unlike text, it owns
// arbitrary bytes and never validates UTF-8 or scans for a terminator.
vx_result vx_http_blob(const void *src, size_t length) {
    return (vx_result){length ? vx_copy(src, length) : VX_EMPTY, VX_EMPTY};
}

static uint64_t http_new_id(void) {
#ifdef VX_service
    static _Atomic uint64_t next;
    uint64_t id = atomic_fetch_add_explicit(&next, 1, memory_order_relaxed);
    if (id == UINT64_MAX) vx_fail("HTTP identifier space exhausted");
    return id + 1;
#else
    static uint64_t next;
    if (next == UINT64_MAX) vx_fail("HTTP identifier space exhausted");
    return ++next;
#endif
}

static uint64_t http_id(const char *s) {
    uint64_t n = 0;
    if (*s == '0') return 0;
    for (; *s; ++s) {
        unsigned digit = (unsigned)(*s - '0');
        if (digit > 9 || n > (UINT64_MAX - digit) / 10) return 0;
        n = n * 10 + digit;
    }
    return n;
}

static vx_result http_number(uint64_t n) {
    char text[24];
    int written = snprintf(text, sizeof text, "%llu", (unsigned long long)n);
    return vx_ok(text, (size_t)written);
}
