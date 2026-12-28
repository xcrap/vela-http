// RFC 6455 over HTTP/1.1. Vela owns opaque ids. Each slot owns either one
// libcurl connection (client) or a detached native server socket.
#ifdef __linux__
#include <openssl/sha.h>
#else
#include <CommonCrypto/CommonDigest.h>
#endif

enum { WS_SLOTS = 32, WS_HEAD = 16384, WS_TIMEOUT = 300000 };
typedef struct {
    uint64_t id;
    CURL *client;
    int fd, timeout, last;
    // Keep any bytes following the handshake or the end of one frame.
    unsigned char input[4096];
    size_t pos, end;
} ws_socket;
static HTTP_LOCAL ws_socket ws_sockets[WS_SLOTS];
static const char ws_invalid[] = "unknown or closed WebSocket";

static ws_socket *ws_find(uint64_t id) {
    for (size_t i = 0; i < WS_SLOTS; i++)
        if (ws_sockets[i].id == id) return &ws_sockets[i];
    return NULL;
}

static ws_socket *ws_get(const char *handle) {
    uint64_t id = http_id(handle);
    return id ? ws_find(id) : NULL;
}

static void ws_drop(ws_socket *s) {
    if (s->client) curl_easy_cleanup(s->client);
    else if (s->fd >= 0) close(s->fd);
    *s = (ws_socket){0};
}

static vx_result ws_fail(ws_socket *s, const char *why) {
    ws_drop(s);
    return vx_error(why);
}

static vx_result ws_io_failure(ws_socket *s, int64_t deadline) {
    return ws_fail(s, now_ms() >= deadline ? "WebSocket timeout" : "WebSocket connection interrupted");
}

// First try the transfer. curl may have buffered TLS data even when the
// underlying socket isn't readable. A single absolute deadline covers all
// partial reads, fragments and control frames of an operation.
static size_t ws_transfer(ws_socket *s, bool writing, void *p, size_t n, int64_t deadline) {
    while (now_ms() < deadline) {
        if (s->client) {
            size_t count = 0;
            CURLcode rc = writing ? curl_easy_send(s->client, p, n, &count)
                                  : curl_easy_recv(s->client, p, n, &count);
            if (rc == CURLE_OK && (count || !writing)) return count;
            if (rc != CURLE_AGAIN && rc != CURLE_OK) return 0;
        } else {
            ssize_t count = writing ? http_send_bytes(s->fd, p, n) : recv(s->fd, p, n, 0);
            if (count >= 0) return (size_t)count;
            if (errno == EINTR) continue;
            if (errno != EAGAIN && errno != EWOULDBLOCK) return 0;
        }
        if (!ready(s->fd, writing ? POLLOUT : POLLIN, deadline)) return 0;
    }
    return 0;
}

static bool ws_write(ws_socket *s, const void *buf, size_t n, int64_t deadline) {
    const unsigned char *p = buf;
    while (n) {
        size_t wrote = ws_transfer(s, true, (void *)p, n, deadline);
        if (!wrote) return false;
        p += wrote;
        n -= wrote;
    }
    return true;
}

static bool ws_read(ws_socket *s, void *buf, size_t n, int64_t deadline) {
    unsigned char *p = buf;
    while (n) {
        size_t take = s->end - s->pos;
        if (take) {
            if (take > n) take = n;
            memcpy(p, s->input + s->pos, take);
            s->pos += take;
        } else if (n >= sizeof s->input) {
            take = ws_transfer(s, false, p, n, deadline);
            if (!take) return false;
        } else {
            s->pos = 0;
            s->end = ws_transfer(s, false, s->input, sizeof s->input, deadline);
            if (!s->end) return false;
            continue;
        }
        n -= take;
        p += take;
    }
    return true;
}

static bool ws_connection(const char *value) {
    bool upgrade = false;
    for (;;) {
        value += strspn(value, " \t");
        size_t n = strspn(value, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&'*+-.^_`|~");
        if (!n || (n == 5 && !strncasecmp(value, "close", n))) return false;
        if (n == 7 && !strncasecmp(value, "upgrade", n)) upgrade = true;
        value += n;
        value += strspn(value, " \t");
        if (!*value) return upgrade;
        if (*value++ != ',') return false;
    }
}

static bool ws_accept_request(const char *upgrade, const char *connection,
                              const char *version, const char *key) {
    if (strcasecmp(upgrade, "websocket") || !ws_connection(connection)
        || strcmp(version, "13") || strlen(key) != 24) return false;
    size_t n = 0;
    unsigned char *decoded = http_b64_decode(key, &n);
    bool ok = decoded && n == 16;
    free(decoded);
    return ok;
}

// The protocol fixes both the GUID and the digest for this handshake.
static char *ws_accept_key(const char *key) {
    char input[61];
    unsigned char digest[20];
    int n = snprintf(input, sizeof input, "%s258EAFA5-E914-47DA-95CA-C5AB0DC85B11", key);
    if (n != 60) return NULL;
#ifdef __linux__
    if (!SHA1((const unsigned char *)input, 60, digest)) return NULL;
#else
    if (!CC_SHA1(input, 60, digest)) return NULL;
#endif
    return http_b64_encode(digest, sizeof digest);
}

vx_result vx_http_ws_upgrade(const char *request, uint64_t timeout) {
    if (!timeout || timeout > WS_TIMEOUT) return vx_error("WebSocket timeout must be 1..300000 ms");
    ws_socket *s = ws_find(0);
    if (!s) return vx_error("WebSocket limit reached");
#ifdef VX_service
    if (*request == '@') {
        int fd = vx_transport_upgrade(request);
        if (fd < 0) return vx_error("invalid WebSocket upgrade request");
        if (!hs_setup(fd)) { close(fd); return vx_error("WebSocket setup failed"); }
        *s = (ws_socket){ .fd = fd, .timeout = (int)timeout, .id = http_new_id() };
        return http_number(s->id);
    }
#endif
    const char *error = NULL;
    char key[25];
    int fd = hs_upgrade(request, &error, key);
    if (fd < 0) return vx_error(error);
    *s = (ws_socket){ .fd = fd, .timeout = (int)timeout, .id = http_new_id() };
    char *accept = ws_accept_key(key);
    if (!accept) return ws_fail(s, "cannot create WebSocket handshake");
    char reply[256];
    int n = snprintf(reply, sizeof reply, "HTTP/1.1 101 Switching Protocols\r\n"
                     "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept);
    free(accept);
    int64_t deadline = now_ms() + s->timeout;
    if (n < 0 || (size_t)n >= sizeof reply || !ws_write(s, reply, (size_t)n, deadline))
        return ws_io_failure(s, deadline);
    return http_number(s->id);
}

static bool ws_headers(const char *headers) {
    if (strlen(headers) >= WS_HEAD) return false;
    for (const char *line = headers; *line; ) {
        const char *end = strstr(line, "\r\n");
        size_t n = end ? (size_t)(end - line) : strlen(line), key;
        if (!hc_field(line, n, &key) || !strncasecmp(line, "Sec-WebSocket-", 14)
            || !strncasecmp(line, "Proxy-", 6) || hc_name(line, key, "Host")
            || hc_name(line, key, "Connection") || hc_name(line, key, "Upgrade")
            || hc_name(line, key, "Content-Length") || hc_name(line, key, "Transfer-Encoding")
            || hc_name(line, key, "Expect") || hc_name(line, key, "Trailer")
            || hc_name(line, key, "TE")) return false;
        if (!end) break;
        line = end + 2;
    }
    return true;
}

static bool ws_accepted(char *response, const char *expected) {
    if (strncmp(response, "HTTP/1.1 101 ", 13)) return false;
    char *end = strstr(response, "\r\n");
    if (!end || !hc_value(response, (size_t)(end - response))) return false;
    bool upgraded = false, connection = false, accepted = false;
    for (;;) {
        char *name = end + 2;
        end = strstr(name, "\r\n");
        if (!end) return false;
        if (end == name) return upgraded && connection && accepted;
        size_t key;
        if (!hc_field(name, (size_t)(end - name), &key)) return false;
        name[key] = *end = 0;
        char *value = name + key + 1;
        value += strspn(value, " \t");
        char *last = end;
        while (last > value && (last[-1] == ' ' || last[-1] == '\t')) *--last = 0;
        if (!strcasecmp(name, "Upgrade")) {
            if (upgraded || strcasecmp(value, "websocket")) return false;
            upgraded = true;
        } else if (!strcasecmp(name, "Connection")) {
            if (connection || !ws_connection(value)) return false;
            connection = true;
        } else if (!strcasecmp(name, "Sec-WebSocket-Accept")) {
            if (accepted || strcmp(value, expected)) return false;
            accepted = true;
        } else if (!strcasecmp(name, "Sec-WebSocket-Protocol")
                   || !strcasecmp(name, "Sec-WebSocket-Extensions")
                   || !strcasecmp(name, "Content-Length") || !strcasecmp(name, "Transfer-Encoding")) {
            return false;
        }
    }
}

static const char *ws_dial(ws_socket *s, const char *url) {
    CURL *client = s->client = curl_easy_init();
    if (!client) return "WebSocket client initialization failed";
    CURLcode rc;
#define WS_SET(option, value) do { \
    rc = curl_easy_setopt(client, option, value); \
    if (rc != CURLE_OK) return curl_easy_strerror(rc); \
} while (0)
    WS_SET(CURLOPT_PROTOCOLS_STR, "http,https");
    WS_SET(CURLOPT_DISALLOW_USERNAME_IN_URL, 1L);
    WS_SET(CURLOPT_URL, url);
    WS_SET(CURLOPT_HTTP_VERSION, (long)CURL_HTTP_VERSION_1_1);
    WS_SET(CURLOPT_CONNECT_ONLY, 1L);
    WS_SET(CURLOPT_PROXY, "");
    WS_SET(CURLOPT_NOSIGNAL, 1L);
    WS_SET(CURLOPT_TIMEOUT_MS, (long)s->timeout);
#undef WS_SET
    rc = curl_easy_perform(client);
    if (rc != CURLE_OK) return curl_easy_strerror(rc);
    if (curl_easy_getinfo(client, CURLINFO_ACTIVESOCKET, &s->fd) != CURLE_OK || s->fd < 0)
        return "WebSocket connection unavailable";
#ifdef __APPLE__
    int yes = 1;
    if (setsockopt(s->fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, sizeof yes) < 0) return strerror(errno);
#endif
    return NULL;
}

// Use the same URL parser for the Host field, request target and connection.
// CONNECT_ONLY gives us a verified TLS channel for wss even when the system
// libcurl lacks its own WebSocket engine.
static const char *ws_open(ws_socket *s, const char *url, const char *headers) {
    bool secure = !strncasecmp(url, "wss://", 6);
    if (!secure && strncasecmp(url, "ws://", 5)) return "expected a ws:// or wss:// URL";
    const char *authority = url + (secure ? 6 : 5);
    if (!*authority || *authority == '/' || strpbrk(url, "#\\") || strlen(url) > 8192)
        return "invalid WebSocket URL";
    for (const unsigned char *p = (const unsigned char *)url; *p; ++p)
        if (*p <= 32 || *p >= 127) return "expected a percent-encoded WebSocket URL";
    if (!ws_headers(headers)) return "invalid or reserved WebSocket request header";
    char target[8196], head[WS_HEAD + 1];
    snprintf(target, sizeof target, "%s://%s", secure ? "https" : "http", authority);
    CURLU *parsed = curl_url();
    char *host = NULL, *port = NULL, *path = NULL, *query = NULL;
    char *key = NULL, *expected = NULL;
    const char *error = "invalid WebSocket URL";
    if (!parsed || curl_url_set(parsed, CURLUPART_URL, target, CURLU_DISALLOW_USER)
        || curl_url_get(parsed, CURLUPART_HOST, &host, 0)
        || curl_url_get(parsed, CURLUPART_PATH, &path, 0)) goto done;
    CURLUcode rc = curl_url_get(parsed, CURLUPART_QUERY, &query, 0);
    if (rc && rc != CURLUE_NO_QUERY) goto done;
    rc = curl_url_get(parsed, CURLUPART_PORT, &port, CURLU_NO_DEFAULT_PORT);
    if (rc && rc != CURLUE_NO_PORT) goto done;
    if (host[strspn(host, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-.[]:_")]) goto done;
    unsigned char nonce[16];
    arc4random_buf(nonce, sizeof nonce);
    key = http_b64_encode(nonce, sizeof nonce);
    expected = key ? ws_accept_key(key) : NULL;
    error = "cannot create WebSocket handshake";
    if (!expected) goto done;
    size_t len = strlen(headers);
    bool terminated = !len || (len >= 2 && !strcmp(headers + len - 2, "\r\n"));
    int n = snprintf(head, sizeof head, "GET %s%s%s HTTP/1.1\r\nHost: %s%s%s\r\n"
                     "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
                     "Sec-WebSocket-Key: %s\r\n%s%s\r\n", path, query ? "?" : "", query ? query : "",
                     host, port ? ":" : "", port ? port : "", key, headers, terminated ? "" : "\r\n");
    error = "WebSocket request headers exceed 16 KiB";
    if (n < 0 || (size_t)n >= sizeof head) goto done;

    int64_t deadline = now_ms() + s->timeout;
    error = ws_dial(s, target);
    if (error) goto done;
    error = "WebSocket handshake failed or timed out";
    if (!ws_write(s, head, (size_t)n, deadline)) goto done;
    for (size_t i = 0; i < WS_HEAD; ++i) {
        if (!ws_read(s, head + i, 1, deadline)) goto done;
        if (!head[i]) { error = "invalid WebSocket handshake"; goto done; }
        if (i >= 3 && !memcmp(head + i - 3, "\r\n\r\n", 4)) {
            head[i + 1] = 0;
            error = ws_accepted(head, expected) ? NULL : "invalid WebSocket handshake";
            goto done;
        }
    }
    error = "WebSocket response headers exceed 16 KiB";
done:
    curl_url_cleanup(parsed);
    curl_free(host);
    curl_free(port);
    curl_free(path);
    curl_free(query);
    free(key);
    free(expected);
    return error;
}

vx_result vx_http_ws_connect(const char *url, const char *headers, uint64_t timeout) {
    if (!timeout || timeout > WS_TIMEOUT) return vx_error("WebSocket timeout must be 1..300000 ms");
    ws_socket *s = ws_find(0);
    if (!s) return vx_error("WebSocket limit reached");
    *s = (ws_socket){ .fd = -1, .timeout = (int)timeout, .id = http_new_id() };
    const char *error = ws_open(s, url, headers);
    return error ? ws_fail(s, error) : http_number(s->id);
}

// Outbound frames are complete. Mask a temporary block, preserving borrowed
// application storage and the position in the mask across short writes.
static bool ws_frame(ws_socket *s, unsigned opcode, const void *buf, size_t n, int64_t deadline) {
    unsigned char head[14];
    head[0] = 0x80 | opcode;
    int extra = n < 126 ? 0 : n < 65536 ? 2 : 8;
    head[1] = (s->client ? 0x80 : 0) | (extra == 8 ? 127 : extra == 2 ? 126 : n);
    for (int i = 0; i < extra; i++) head[2 + i] = (unsigned char)(n >> (8 * (extra - i - 1)));
    unsigned char *mask = head + 2 + extra;
    if (s->client) arc4random_buf(mask, 4);
    if (!ws_write(s, head, 2 + extra + (s->client ? 4 : 0), deadline)) return false;
    if (!s->client) return ws_write(s, buf, n, deadline);
    const unsigned char *data = buf;
    unsigned char block[4096];
    for (size_t pos = 0; pos < n; ) {
        size_t size = n - pos < sizeof block ? n - pos : sizeof block;
        for (size_t i = 0; i < size; i++) block[i] = data[pos + i] ^ mask[(pos + i) % 4];
        if (!ws_write(s, block, size, deadline)) return false;
        pos += size;
    }
    return true;
}

static vx_result ws_send(ws_socket *s, unsigned opcode, const void *buf, size_t n) {
    if (!s) return vx_error(ws_invalid);
    if (opcode == 9 && n > 125) return vx_error("WebSocket ping exceeds 125 bytes");
    if (n > BODY_LIMIT) return vx_error("WebSocket message exceeds 16 MiB");
    int64_t deadline = now_ms() + s->timeout;
    if (!ws_frame(s, opcode, buf, n, deadline)) return ws_io_failure(s, deadline);
    return vx_ok("", 0);
}

vx_result vx_http_ws_send(const char *id, const char *text) {
    return ws_send(ws_get(id), 1, text, vx_len(text));
}

vx_result vx_http_ws_ping(const char *id, const char *text) {
    return ws_send(ws_get(id), 9, text, vx_len(text));
}

vx_result vx_http_ws_send_binary(const char *id, const char *base64) {
    if (vx_len(base64) > 4 * ((BODY_LIMIT + 2) / 3)) return vx_error("WebSocket message exceeds 16 MiB");
    size_t n;
    unsigned char *data = http_b64_decode(base64, &n);
    if (!data) return vx_error("invalid WebSocket base64");
    vx_result result = ws_send(ws_get(id), 2, data, n);
    free(data);
    return result;
}

vx_result vx_http_ws_binary(const char *id) {
    ws_socket *s = ws_get(id);
    if (!s) return vx_error(ws_invalid);
    if (!s->last) return vx_error("no WebSocket message received yet");
    return http_number(s->last == 2);
}

static bool ws_code(uint64_t code, bool from_client) {
    return (code >= 1000 && code <= 1003) || (code >= 1007 && code <= 1014
           && (code != 1010 || from_client)) || (code >= 3000 && code <= 4999);
}

typedef struct {
    unsigned char *bytes;
    size_t len, capacity;
    unsigned opcode, fragments;
} ws_message;

static bool ws_grow(ws_message *m, size_t n) {
    if (m->bytes && m->capacity >= n) return true;
    size_t capacity = m->capacity ? m->capacity : 1024;
    while (capacity < n) capacity *= 2;
    unsigned char *bytes = realloc(m->bytes, capacity);
    if (!bytes) return false;
    m->bytes = bytes;
    m->capacity = capacity;
    return true;
}

static vx_result ws_reject(ws_socket *s, unsigned code, const char *why, int64_t deadline, bool closing) {
    unsigned char data[] = { code >> 8, code & 255 };
    if (!closing) ws_frame(s, 8, data, 2, deadline);
    return ws_fail(s, why);
}

// Read a complete message or, following a local close, wait for the other
// endpoint's close frame. Protocol errors are terminal, including timeouts
// part way through a frame. Never recycle an id for a half-consumed stream.
static vx_result ws_receive(ws_socket *s, ws_message *m, int64_t deadline, bool closing) {
    for (;;) {
        unsigned char header[2], mask[4], control[125];
        if (!ws_read(s, header, 2, deadline)) return ws_io_failure(s, deadline);
        unsigned opcode = header[0] & 15;
        bool final = header[0] & 128, masked = header[1] & 128;
        uint64_t n = header[1] & 127;
        if ((header[0] & 112) || masked == (s->client != NULL)) goto protocol;
        if (opcode >= 8) {
            if (opcode > 10 || !final || n > 125) goto protocol;
        } else {
            if (opcode > 2 || (opcode == 0) != (m->opcode != 0)) goto protocol;
            if (opcode) m->opcode = opcode;
            if (n >= 126) {
                unsigned char size[8];
                size_t extra = n == 126 ? 2 : 8;
                if (!ws_read(s, size, extra, deadline)) return ws_io_failure(s, deadline);
                n = 0;
                for (size_t i = 0; i < extra; ++i) n = (n << 8) | size[i];
                if (n < 126 || (extra == 8 && (n < 65536 || (size[0] & 128)))) goto protocol;
            }
            if (n > BODY_LIMIT - m->len || ++m->fragments > 4096)
                return ws_reject(s, 1009, "WebSocket message limit exceeded", deadline, closing);
            if (!ws_grow(m, m->len + n))
                return ws_reject(s, 1011, "WebSocket allocation failed", deadline, closing);
        }

        unsigned char *data = opcode >= 8 ? control : m->bytes + m->len;
        if ((masked && !ws_read(s, mask, 4, deadline)) || !ws_read(s, data, n, deadline))
            return ws_io_failure(s, deadline);
        if (masked) for (size_t i = 0; i < n; ++i) data[i] ^= mask[i % 4];

        if (opcode == 8) {
            if (n == 1) goto protocol;
            unsigned code = n ? ((unsigned)data[0] << 8) | data[1] : 0;
            if (n && !ws_code(code, !s->client)) goto protocol;
            if (n && !vx_validate_utf8(data + 2, n - 2, 0)) goto utf8;
            if (!closing) {
                if (code == 1010) n = 0;  // 1010 is a client-only status.
                ws_frame(s, 8, data, n, deadline);
                char reason[48];
                snprintf(reason, sizeof reason, "WebSocket peer closed (%u)", code);
                return ws_fail(s, code ? reason : "WebSocket peer closed");
            }
            ws_drop(s);
            return vx_ok("", 0);
        }
        if (opcode == 9) {
            if (!ws_frame(s, 10, data, n, deadline)) return ws_io_failure(s, deadline);
            continue;
        }
        if (opcode == 10) continue;

        m->len += n;
        if (!final) continue;
        if (m->opcode == 1 && !vx_validate_utf8(m->bytes, m->len, 0)) goto utf8;
        if (closing) {
            m->len = m->opcode = m->fragments = 0;
            continue;
        }
        s->last = m->opcode;
        if (m->opcode == 2) return http_encoded(m->bytes, m->len);
        if (memchr(m->bytes, 0, m->len))
            return ws_reject(s, 1003, "WebSocket text contains NUL", deadline, closing);
        return vx_ok((const char *)m->bytes, m->len);
    }
protocol:
    return ws_reject(s, 1002, "invalid WebSocket frame", deadline, closing);
utf8:
    return ws_reject(s, 1007, "invalid WebSocket UTF-8", deadline, closing);
}

vx_result vx_http_ws_read(const char *id) {
    ws_socket *s = ws_get(id);
    if (!s) return vx_error(ws_invalid);
    ws_message m = {0};
    vx_result result = ws_receive(s, &m, now_ms() + s->timeout, false);
    free(m.bytes);
    return result;
}

vx_result vx_http_ws_close(const char *id, uint64_t code, const char *reason) {
    ws_socket *s = ws_get(id);
    if (!s) return vx_error(ws_invalid);
    if (!ws_code(code, s->client != NULL)) return vx_error("invalid WebSocket close code");
    size_t n = vx_len(reason);
    if (n > 123) return vx_error("WebSocket close reason exceeds 123 bytes");
    unsigned char data[125] = { code >> 8, code & 255 };
    memcpy(data + 2, reason, n);
    int64_t deadline = now_ms() + s->timeout;
    if (!ws_frame(s, 8, data, n + 2, deadline)) return ws_io_failure(s, deadline);
    ws_message m = {0};
    vx_result result = ws_receive(s, &m, deadline, true);
    free(m.bytes);
    return result;
}
