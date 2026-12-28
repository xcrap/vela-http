// HTTP text client and a single-page loopback preview server.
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

static vx_result request(const char *url, const char *data) {
    if (strncasecmp(url, "http://", 7) && strncasecmp(url, "https://", 8))
        return vx_error("expected an http:// or https:// URL");
    if (data && vx_len(data) > BODY_LIMIT) return vx_error("HTTP request exceeds 16 MiB");

    CURL *handle = curl_easy_init();
    if (!handle) return vx_error("HTTP client initialization failed");
    struct curl_slist *headers = NULL;
    response body = {.easy = handle};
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
    SET(CURLOPT_CONNECTTIMEOUT_MS, 3000L);
    SET(CURLOPT_TIMEOUT_MS, 10000L);
    SET(CURLOPT_WRITEFUNCTION, receive_body);
    SET(CURLOPT_WRITEDATA, &body);
    if (data) {
        headers = curl_slist_append(NULL, "Content-Type: text/plain; charset=utf-8");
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
    if (body.failure) {
        result = vx_error(body.failure);
    } else if (code != CURLE_OK) {
        result = vx_error(curl_easy_strerror(code));
    } else if (status < 200 || status >= 300) {
        char msg[64];
        snprintf(msg, sizeof msg, "HTTP status %ld", status);
        result = vx_error(msg);
    } else if (!body.len) {
        result = vx_ok("", 0);
    } else if (!vx_utf8(response_bytes(&body), body.len)) {
        result = vx_error("expected NUL-free UTF-8 text");
    } else {
        result = (vx_result){take_response(&body), VX_EMPTY};
    }
    free(body.storage);
    return result;
}

vx_result vx_http_get(const char *url) { return request(url, NULL); }
vx_result vx_http_post(const char *url, const char *body) { return request(url, body); }

#endif

// Each accepted connection has one deadline including all reads and writes,
// even if a client continually sends partial headers.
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

static void send_bytes(int fd, const char *data, size_t len, int64_t deadline) {
    while (len && ready(fd, POLLOUT, deadline)) {
        ssize_t n = http_send_bytes(fd, data, len);
        if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (n <= 0) break;
        data += n;
        len -= (size_t)n;
    }
}

static bool token(const char *value) {
    const char *allowed = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&'*+-.^_`|~";
    return *value && value[strspn(value, allowed)] == '\0';
}

static bool local_host(const char *host, uint64_t port) {
    const char *colon = strchr(host, ':');
    size_t len = colon ? (size_t)(colon - host) : strlen(host);
    if (len != 9 || (strncasecmp(host, "localhost", len) && strncmp(host, "127.0.0.1", len)))
        return false;
    if (!colon) return true;
    char expected[8];
    snprintf(expected, sizeof expected, "%u", (unsigned)port);
    return !strcmp(colon + 1, expected);
}

// Parse just the HTTP/1 subset needed for a single immutable page. The
// request path is compared literally and never resolves to a filesystem path.
static const char *classify(char *buf, uint64_t port, bool *head) {
    const char *bad = "400 Bad Request";
    char *line = strstr(buf, "\r\n");
    if (!line) return bad;
    *line = '\0';
    char *path = strchr(buf, ' ');
    if (!path) return bad;
    *path++ = '\0';
    char *version = strchr(path, ' ');
    if (!version) return bad;
    *version++ = '\0';
    bool http11 = !strcmp(version, "HTTP/1.1");
    if (!http11 && strcmp(version, "HTTP/1.0")) return bad;
    if (*path != '/' || !token(buf)) return bad;
    for (const unsigned char *p = (unsigned char *)path; *p; ++p)
        if (*p <= 32 || *p >= 127 || *p == '#') return bad;

    bool host = false, size = false;
    for (line += 2; strncmp(line, "\r\n", 2); ) {
        char *end = strstr(line, "\r\n");
        if (!end) return bad;
        *end = '\0';
        char *colon = strchr(line, ':');
        if (!colon) return bad;
        *colon = '\0';
        if (!token(line)) return bad;
        char *value = colon + 1;
        value += strspn(value, " \t");
        for (const unsigned char *p = (unsigned char *)value; *p; ++p)
            if ((*p < 32 && *p != '\t') || *p == 127) return bad;
        char *tail = end;
        while (tail > value && (tail[-1] == ' ' || tail[-1] == '\t')) *--tail = '\0';
        if (!strcasecmp(line, "Host")) {
            if (host || !local_host(value, port)) return bad;
            host = true;
        } else if (!strcasecmp(line, "Content-Length")) {
            if (size || strcmp(value, "0")) return bad;
            size = true;
        } else if (!strcasecmp(line, "Transfer-Encoding")) {
            return bad;
        }
        line = end + 2;
    }
    if (http11 && !host) return bad;
    *head = !strcmp(buf, "HEAD");
    if (!*head && strcmp(buf, "GET")) return "405 Method Not Allowed";
    if (path[1] && path[1] != '?') return "404 Not Found";
    return "200 OK";
}

static void serve_one(int fd, uint64_t port, const char *html) {
#ifdef __APPLE__
    int yes = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, sizeof yes) < 0) return;
#endif
    if (fcntl(fd, F_SETFL, O_NONBLOCK) < 0) return;
    int64_t deadline = now_ms() + CONNECTION_MS;
    char buf[HEADER_LIMIT + 1];
    size_t used = 0;
    bool head = false;
    const char *status = "431 Request Header Fields Too Large";
    while (used < HEADER_LIMIT) {
        if (!ready(fd, POLLIN, deadline)) return;
        ssize_t n = recv(fd, buf + used, HEADER_LIMIT - used, 0);
        if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (n <= 0) return;
        if (memchr(buf + used, 0, (size_t)n)) {
            status = "400 Bad Request";
            break;
        }
        size_t start = used > 3 ? used - 3 : 0;
        used += (size_t)n;
        buf[used] = '\0';
        char *end = strstr(buf + start, "\r\n\r\n");
        if (end) {
            status = end + 4 == buf + used ? classify(buf, port, &head) : "400 Bad Request";
            break;
        }
    }
    size_t length = status[0] == '2' ? vx_len(html) : 0;
    char header[512];
    int n = snprintf(header, sizeof header,
        "HTTP/1.1 %s\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %zu\r\n"
        "Connection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n%s\r\n",
        status, length, !strncmp(status, "405", 3) ? "Allow: GET, HEAD\r\n" : "");
    if (n < 0 || (size_t)n >= sizeof header) return;
    send_bytes(fd, header, (size_t)n, deadline);
    if (!head && length) send_bytes(fd, html, length, deadline);
}

vx_result vx_http_serve(uint64_t port, const char *html, uint64_t max_requests) {
    if (!port || port > 65535) return vx_error("HTTP port must be in 1..65535");
    if (vx_len(html) > BODY_LIMIT) return vx_error("HTTP page exceeds 16 MiB");
    int server = socket(AF_INET, SOCK_STREAM, 0);
    if (server < 0) return vx_error(strerror(errno));
    struct sockaddr_in address = {
#ifdef __APPLE__
        .sin_len = sizeof address,
#endif
        .sin_family = AF_INET, .sin_port = htons((uint16_t)port),
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
    };
    int yes = 1;
    if (setsockopt(server, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes) < 0 ||
        bind(server, (struct sockaddr *)&address, sizeof address) < 0 ||
        listen(server, 16) < 0) goto fail;
    for (uint64_t count = 0; !max_requests || count < max_requests; ) {
        int fd = accept(server, NULL, NULL);
        if (fd < 0) {
            if (errno == EINTR) continue;
            goto fail;
        }
        serve_one(fd, port, html);
        close(fd);
        ++count;
    }
    close(server);
    return vx_ok("", 0);
fail: {
        int err = errno;
        close(server);
        return vx_error(strerror(err));
    }
}

#if !defined(VX_SERVER_ONLY) && !defined(VX_SIMPLE_CLIENT)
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
