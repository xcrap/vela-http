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

static const char http_alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static char *http_b64_encode(const void *src, size_t n) {
    if (n > (SIZE_MAX / 4 - 1) * 3) return NULL;
    const unsigned char *p = src;
    size_t len = (n + 2) / 3 * 4;
    char *text = malloc(len + 1);
    if (!text) return NULL;
    size_t i = 0;
    for (size_t j = 0; j < len; j += 4) {
        size_t left = n - i;
        unsigned v = (unsigned)p[i++] << 16;
        if (left > 1) v |= (unsigned)p[i++] << 8;
        if (left > 2) v |= p[i++];
        text[j] = http_alphabet[v >> 18];
        text[j+1] = http_alphabet[(v >> 12) & 63];
        text[j+2] = left > 1 ? http_alphabet[(v >> 6) & 63] : '=';
        text[j+3] = left > 2 ? http_alphabet[v & 63] : '=';
    }
    text[len] = 0;
    return text;
}

static int http_digit(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    return c == '+' ? 62 : c == '/' ? 63 : -1;
}

// Reject misplaced padding and non-zero unused bits. The WebSocket handshake
// also passes ordinary C strings, which do not have a Vela length prefix.
static unsigned char *http_b64_decode(const char *text, size_t *n) {
    size_t len = strlen(text);
    if (len % 4) return NULL;
    unsigned char *bytes = malloc(len / 4 * 3 + 1);
    if (!bytes) return NULL;
    size_t used = 0;
    for (size_t i = 0; i < len; i += 4) {
        int a = http_digit(text[i]), b = http_digit(text[i+1]);
        bool pad2 = text[i+2] == '=', pad3 = text[i+3] == '=';
        int c = pad2 ? 0 : http_digit(text[i+2]), d = pad3 ? 0 : http_digit(text[i+3]);
        if (a < 0 || b < 0 || c < 0 || d < 0 ||
            ((pad2 || pad3) && i + 4 != len) ||
            (pad2 && (!pad3 || (b & 15))) || (pad3 && (c & 3))) {
            free(bytes);
            return NULL;
        }
        bytes[used++] = (a << 2) | (b >> 4);
        if (!pad2) bytes[used++] = (b << 4) | (c >> 2);
        if (!pad3) bytes[used++] = (c << 6) | d;
    }
    bytes[used] = 0;
    *n = used;
    return bytes;
}

static vx_result http_encoded(const void *src, size_t n) {
    if (n > BODY_LIMIT) return vx_error("HTTP data exceeds 16 MiB");
    char *data = http_b64_encode(src, n);
    if (!data) return vx_error("HTTP allocation failed");
    vx_result result = vx_ok(data, strlen(data));
    free(data);
    return result;
}

vx_result vx_http_encode(const char *text) { return http_encoded(text, vx_len(text)); }
vx_result vx_http_bytes(const uint8_t *base, uint64_t n) { return http_encoded(base, n); }
vx_result vx_http_decode(const char *text) {
    if (vx_len(text) > 4 * ((BODY_LIMIT + 2) / 3)) return vx_error("HTTP data exceeds 16 MiB");
    size_t n;
    unsigned char *data = http_b64_decode(text, &n);
    if (!data) return vx_error("invalid base64");
    vx_result result = n <= BODY_LIMIT ? vx_ok((char *)data, n) : vx_error("HTTP data exceeds 16 MiB");
    free(data);
    return result;
}

// Decode and validate before touching the destination, including when a
// caller supplies an invalid encoding or an undersized byte buffer.
vx_result vx_http_decode_into(const char *text, uint8_t *dest, uint64_t capacity) {
    if (vx_len(text) > 4 * ((BODY_LIMIT + 2) / 3)) return vx_error("HTTP data exceeds 16 MiB");
    size_t n;
    unsigned char *data = http_b64_decode(text, &n);
    if (!data) return vx_error("invalid base64");
    if (n > BODY_LIMIT || n > capacity) {
        free(data);
        return vx_error(n > BODY_LIMIT ? "HTTP data exceeds 16 MiB" : "destination buffer too small");
    }
    if (n) memcpy(dest, data, n);
    free(data);
    return http_number(n);
}

uint64_t vx_http_clock_millis(void) { return (uint64_t)now_ms(); }

vx_result vx_http_bytes_text(const uint8_t *input, size_t length) {
    return vx_ok(length ? (const char *)input : "", length);
}
