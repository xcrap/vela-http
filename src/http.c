// HTTP text client and shared native transport helpers.
#include "../../vela/src/vela.h"
#include <arpa/inet.h>
#ifndef VX_SERVER_ONLY
#include <curl/curl.h>
#endif
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

enum { BODY_LIMIT = 16 * 1024 * 1024, HEADER_LIMIT = 8192, CONNECTION_MS = 5000 };

#ifndef VX_SERVER_ONLY
typedef struct {
    CURL *easy;
    char *storage;
    size_t len, capacity, prefix;
    const char *failure;
} response;

// Leave room for the Vela string header, any structured response prefix,
// and the final NUL. The transfer owns storage until validation succeeds.
static char *response_bytes(response *body) {
    return body->storage ? body->storage + 16 + body->prefix : NULL;
}

static char *take_response(response *body) {
    size_t len = body->prefix + body->len;
    // A redirect may leave a large allocation behind a much smaller body.
    if (body->capacity > 65536 && len < body->capacity / 2) {
        char *smaller = realloc(body->storage, len + 17);
        if (smaller) body->storage = smaller;
    }
    uint64_t *block = (uint64_t *)body->storage;
    block[0] = 1;
    block[1] = len;
    char *data = body->storage + 16;
    data[len] = 0;
    body->storage = NULL;
    return data;
}

static size_t receive_body(char *ptr, size_t width, size_t count, void *ctx) {
    response *body = ctx;
    if (!width || !count) return 0;
    if (count > (BODY_LIMIT - body->len) / width) {
        body->failure = "HTTP response exceeds 16 MiB";
        return 0;
    }
    size_t n = count * width;
    size_t required = body->prefix + body->len + n;
    if (required > body->capacity) {
        size_t capacity = body->capacity ? body->capacity : 4096;
        // Content-Length is only a hint. It may be absent, or differ from
        // the size after decompression. Streams never reserve a whole file.
        curl_off_t hint;
        if (!body->len && body->easy &&
            curl_easy_getinfo(body->easy, CURLINFO_CONTENT_LENGTH_DOWNLOAD_T, &hint) == CURLE_OK &&
            hint > 0 && hint <= BODY_LIMIT && (size_t)hint >= n)
            capacity = body->prefix + (size_t)hint;
        while (capacity < required) capacity *= 2;
        if (capacity > body->prefix + BODY_LIMIT) capacity = body->prefix + BODY_LIMIT;
        char *storage = realloc(body->storage, capacity + 17);
        if (!storage && capacity > required) {
            capacity = required;
            storage = realloc(body->storage, capacity + 17);
        }
        if (!storage) {
            body->failure = "HTTP response allocation failed";
            return 0;
        }
        body->storage = storage;
        body->capacity = capacity;
    }
    memcpy(response_bytes(body) + body->len, ptr, n);
    body->len += n;
    return n;
}

// A one-shot transfer borrows each line synchronously. A failed policy
// transfers its diagnostic directly to the result after libcurl cleanup.
typedef vx_count (*fetch_policy)(const uint8_t *, size_t, uint64_t *, size_t, uint64_t);
typedef struct {
    CURL *easy;
    fetch_policy check;
    uint64_t state[4];
    const char *error;
} fetch_head;

static size_t fetch_header(char *p, size_t width, size_t count, void *ctx) {
    fetch_head *head = ctx;
    if (head->error || !width || count > 65536 / width) return 0;
    size_t n = count * width, len = n;
    if (len && p[len-1] == '\n') --len;
    if (len && p[len-1] == '\r') --len;
    long status = 0;
    if (!len && curl_easy_getinfo(head->easy, CURLINFO_RESPONSE_CODE, &status) != CURLE_OK) return 0;
    vx_count result = head->check((const uint8_t *)p, len, head->state, 4, status);
    if (*result.error) {
        head->error = result.error;
        return 0;
    }
    vx_release(result.error);
    if (result.value && !vx_utf8(p, len)) {
        head->error = vx_error("invalid HTTP response header or headers exceed 64 KiB").error;
        return 0;
    }
    return n;
}

// The media field is fixed by the bundled Vela client. An empty field
// selects GET. Return a status only when the full transfer completed.
vx_result vx_http_fetch_checked(const char *url, const char *data, const char *media,
        uint64_t connect_ms, uint64_t timeout_ms, uint64_t *out, uint64_t words, fetch_policy check) {
    if (words != 1) return vx_error("expected one HTTP status word");
    out[0] = 0;
    CURL *handle = curl_easy_init();
    if (!handle) return vx_error("HTTP client initialization failed");
    struct curl_slist *headers = NULL;
    response body = {.easy = handle};
    fetch_head head = {.easy = handle, .check = check};
    CURLcode code;
    long status = 0;
    vx_result result;

    // Check each option. In particular, fail closed if a libcurl cannot
    // enforce the protocol list. Leave normal TLS verification enabled.
#define SET(option, value) do { \
    code = curl_easy_setopt(handle, option, value); \
    if (code != CURLE_OK) goto done; \
} while (0)
    SET(CURLOPT_PROTOCOLS_STR, "http,https");
    SET(CURLOPT_DISALLOW_USERNAME_IN_URL, 1L);
    SET(CURLOPT_URL, url);
    SET(CURLOPT_BUFFERSIZE, 64L * 1024);
    SET(CURLOPT_NOSIGNAL, 1L);
    SET(CURLOPT_NOPROXY, "127.0.0.1,localhost,::1");
    SET(CURLOPT_CONNECTTIMEOUT_MS, (long)connect_ms);
    SET(CURLOPT_TIMEOUT_MS, (long)timeout_ms);
    SET(CURLOPT_WRITEFUNCTION, receive_body);
    SET(CURLOPT_WRITEDATA, &body);
    if (check) {
        SET(CURLOPT_SUPPRESS_CONNECT_HEADERS, 1L);
        SET(CURLOPT_HEADERFUNCTION, fetch_header);
        SET(CURLOPT_HEADERDATA, &head);
    }
    if (*media) {
        headers = curl_slist_append(NULL, media);
        if (!headers) {
            code = CURLE_OUT_OF_MEMORY;
            goto done;
        }
        SET(CURLOPT_HTTPHEADER, headers);
        SET(CURLOPT_POSTFIELDSIZE, (long)vx_len(data));
        SET(CURLOPT_POSTFIELDS, data);
    }
#undef SET
    code = curl_easy_perform(handle);
    if (code == CURLE_OK) code = curl_easy_getinfo(handle, CURLINFO_RESPONSE_CODE, &status);
done:
    curl_easy_cleanup(handle);
    curl_slist_free_all(headers);
    if (head.error) {
        result = (vx_result){VX_EMPTY, head.error};
    } else if (body.failure) {
        result = vx_error(body.failure);
    } else if (code != CURLE_OK) {
        result = vx_error(curl_easy_strerror(code));
    } else if (!status) {
        result = vx_error("HTTP status 0");
    } else if (check && head.state[3] != (uint64_t)status) {
        result = vx_error("invalid HTTP status");
    } else {
        out[0] = (uint64_t)status;
        if (!body.len) result = vx_ok("", 0);
        else if (!vx_utf8(response_bytes(&body), body.len))
            result = vx_error("expected NUL-free UTF-8 text");
        else result = (vx_result){take_response(&body), VX_EMPTY};
    }
    free(body.storage);
    return result;
}

// Standalone C callers have no embedded Vela module.
vx_result vx_http_fetch_native(const char *url, const char *data, const char *media,
        uint64_t connect_ms, uint64_t timeout_ms, uint64_t *out, uint64_t words) {
    return vx_http_fetch_checked(url, data, media, connect_ms, timeout_ms, out, words, NULL);
}

static vx_result request(const char *url, const char *data) {
    if (strncasecmp(url, "http://", 7) && strncasecmp(url, "https://", 8))
        return vx_error("expected an http:// or https:// URL");
    if (data && vx_len(data) > BODY_LIMIT) return vx_error("HTTP request exceeds 16 MiB");
    uint64_t code;
    vx_result result = vx_http_fetch_native(url, data,
        data ? "Content-Type: text/plain; charset=utf-8" : "", 3000, 10000, &code, 1);
    if (!code || (code >= 200 && code < 300)) return result;
    vx_release(result.value);
    vx_release(result.error);
    char msg[64];
    snprintf(msg, sizeof msg, "HTTP status %llu", (unsigned long long)code);
    return vx_error(msg);
}

vx_result vx_http_get(const char *url) { return request(url, NULL); }
vx_result vx_http_post(const char *url, const char *body) { return request(url, body); }

#endif

#if !defined(VX_SERVER_ONLY) && !defined(VX_SIMPLE_CLIENT)
static int64_t now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static bool ready(int fd, short events, int64_t deadline) {
    struct pollfd p = {fd, events, 0};
    for (;;) {
        int64_t left = deadline - now_ms();
        if (left <= 0) return false;
        int n = poll(&p, 1, (int)left);
        if (n < 0 && errno == EINTR) continue;
        return n > 0 && (p.revents & events);
    }
}

// Darwin configures SO_NOSIGPIPE on each socket. Linux needs a flag on
// every send, including error responses and detached WebSockets.
static ssize_t http_send_bytes(int fd, const void *data, size_t length) {
#ifdef __linux__
    return send(fd, data, length, MSG_NOSIGNAL);
#else
    return send(fd, data, length, 0);
#endif
}

static bool token(const char *value) {
    const char *allowed = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&'*+-.^_`|~";
    return *value && value[strspn(value, allowed)] == '\0';
}

#include "handlers.h"
#include "common.c"
#include "headers.c"
#include "transfer.c"
#include "server.c"
#include "assets.c"
#include "compression.c"
#include "websocket.c"
#include "client.c"
#include "handlers.c"
#endif
