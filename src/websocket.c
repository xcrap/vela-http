// RFC 6455 over HTTP/1.1. Vela owns opaque ids. Each slot owns either one
// libcurl connection (client) or a detached native server socket.
#ifdef __linux__
#include <openssl/sha.h>
#else
#include <CommonCrypto/CommonDigest.h>
#endif

enum { WS_SLOTS = 1024, WS_HEAD = 16384, WS_TIMEOUT = 300000,
       WS_SHARED = 64 * 1024 * 1024, WS_STEP = 64 * 1024 };
typedef struct {
    unsigned char *data;
    size_t len, cap;
} ws_buffer;

typedef struct {
    bool active, final;
    unsigned opcode;
    size_t len, offset;
    unsigned char mask[4], control[125];
} ws_frame;

// Allocate state only for connected slots. Keep an incomplete header or frame
// across polls. There is room for one complete message in each direction.
typedef struct {
    unsigned char input[4096], reply[131];
    size_t pos, end, sent, reply_sent, reply_len;
    ws_frame frame;
    ws_buffer message, output;
    unsigned opcode, fragments, last;
    bool compressed, inflate_message, complete, closing, peer_closed, probe;
    bool can_handoff;
    ws_handler handler;
    int64_t close_by;
    char protocol[128], error[80];
} ws_live;

typedef struct {
    uint64_t id;
    CURL *client;
    int fd, timeout;
    ws_live *io;
} ws_socket;
static HTTP_LOCAL ws_socket ws_sockets[WS_SLOTS];
static HTTP_LOCAL size_t ws_storage, ws_cursor;
static HTTP_LOCAL uint64_t ws_active;
static const char ws_invalid[] = "unknown or closed WebSocket";

static void ws_free(ws_buffer *b) {
    ws_storage -= b->cap;
    free(b->data);
    *b = (ws_buffer){0};
}

static bool ws_reserve(ws_buffer *b, size_t n) {
    if (b->cap >= n) return true;
    if (n - b->cap > WS_SHARED - ws_storage) return false;
    unsigned char *p = realloc(b->data, n);
    if (!p) return false;
    ws_storage += n - b->cap;
    b->cap = n;
    b->data = p;
    return true;
}

static ws_socket *ws_find(uint64_t id) {
    for (size_t i = 0; i < WS_SLOTS; i++)
        if (ws_sockets[i].id == id) return &ws_sockets[i];
    return NULL;
}

static ws_socket *ws_get(const char *handle) {
    uint64_t id = http_id(handle);
    if (ws_active && id != ws_active) return NULL;
    return id ? ws_find(id) : NULL;
}

static ws_socket *ws_new(uint64_t timeout) {
    ws_socket *s = ws_find(0);
    if (!s) return NULL;
    ws_live *io = calloc(1, sizeof *io);
    if (!io) return NULL;
    io->probe = true;
    *s = (ws_socket){ .fd = -1, .timeout = (int)timeout, .id = http_new_id(), .io = io };
    return s;
}

static void ws_drop(ws_socket *s) {
    if (s->client) curl_easy_cleanup(s->client);
    else if (s->fd >= 0) close(s->fd);
    ws_free(&s->io->message);
    ws_free(&s->io->output);
    free(s->io);
    *s = (ws_socket){0};
}

static vx_result ws_fail(ws_socket *s, const char *why) {
    vx_result error = vx_error(why);
    ws_drop(s);
    return error;
}

static vx_result ws_io_failure(ws_socket *s, int64_t deadline) {
    return ws_fail(s, now_ms() >= deadline ? "WebSocket timeout" : "WebSocket connection interrupted");
}

// Always probe libcurl first. It may have buffered TLS data when the socket
// isn't readable. Zero means would block, negative means EOF or failure.
static ssize_t ws_try_io(ws_socket *s, bool writing, void *p, size_t n) {
    if (s->client) {
        size_t count = 0;
        CURLcode rc = writing ? curl_easy_send(s->client, p, n, &count)
                              : curl_easy_recv(s->client, p, n, &count);
        if (rc == CURLE_AGAIN) return 0;
        return rc == CURLE_OK && (count || writing) ? (ssize_t)count : -1;
    }
    ssize_t count;
    do {
        count = writing ? http_send_bytes(s->fd, p, n) : recv(s->fd, p, n, 0);
    } while (count < 0 && errno == EINTR);
    if (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return 0;
    return count > 0 ? count : -1;
}

// Only the opening handshake uses these synchronous helpers.
static bool ws_write(ws_socket *s, const char *buf, size_t n, int64_t deadline) {
    while (n && now_ms() < deadline) {
        ssize_t wrote = ws_try_io(s, true, (void *)buf, n);
        if (wrote < 0 || (!wrote && !ready(s->fd, POLLOUT, deadline))) return false;
        buf += wrote;
        n -= wrote;
    }
    return !n;
}

static bool ws_getchar(ws_socket *s, char *out, int64_t deadline) {
    ws_live *io = s->io;
    while (io->pos == io->end) {
        if (now_ms() >= deadline) return false;
        ssize_t n = ws_try_io(s, false, io->input, sizeof io->input);
        if (n < 0 || (!n && !ready(s->fd, POLLIN, deadline))) return false;
        io->pos = 0;
        io->end = n;
    }
    *out = io->input[io->pos++];
    return true;
}

// RFC 7692 with no history across messages. Keep zlib entirely optional for
// builds without its headers and for programs which never request compression.
#ifdef HTTP_HAVE_ZLIB
typedef struct {
    http_codec codec;
    int (*start_in)(z_streamp, int, const char *, int);
    int (*decode)(z_streamp, int);
    int (*end_in)(z_streamp);
    int (*sync)(z_streamp);
} ws_zlib;

static bool ws_load(ws_zlib *z) {
    if (!http_load_codec("gzip", &z->codec)) return false;
    z->start_in = dlsym(z->codec.lib, "inflateInit2_");
    z->decode = dlsym(z->codec.lib, "inflate");
    z->end_in = dlsym(z->codec.lib, "inflateEnd");
    z->sync = dlsym(z->codec.lib, "inflateSyncPoint");
    if (z->start_in && z->decode && z->end_in && z->sync) return true;
    dlclose(z->codec.lib);
    return false;
}

static bool ws_has_deflate(void) {
    ws_zlib z = {0};
    if (!ws_load(&z)) return false;
    dlclose(z.codec.lib);
    return true;
}

static const unsigned char ws_tail[4] = {0, 0, 255, 255};

// Leave 14 bytes for the longest possible frame header. If compression grows
// beyond the wire limit the caller can still send the original bytes verbatim.
static bool ws_deflate(ws_buffer *out, const void *data, size_t n) {
    ws_zlib z = {0};
    if (!ws_load(&z)) return false;
    z_stream strm = {0};
    bool ok = false;
    if (z.codec.init(&strm, Z_DEFAULT_COMPRESSION, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY,
                    ZLIB_VERSION, sizeof strm) == Z_OK) {
        strm.next_in = (Bytef *)data;
        strm.avail_in = (uInt)n;
        size_t cap = n + 1024;
        for (;;) {
            if (cap > BODY_LIMIT + 5) cap = BODY_LIMIT + 5;
            if (!ws_reserve(out, cap + 14)) break;
            strm.next_out = out->data + 14 + strm.total_out;
            strm.avail_out = (uInt)(cap - strm.total_out);
            if (z.codec.run(&strm, Z_SYNC_FLUSH) != Z_OK) break;
            if (strm.avail_out) {
                size_t len = strm.total_out;
                if (!strm.avail_in && len >= 4 && !memcmp(out->data + 14 + len - 4, ws_tail, 4)) {
                    out->len = len - 4;
                    ok = true;
                }
                break;
            }
            if (cap == BODY_LIMIT + 5) break;
            cap *= 2;
        }
        z.codec.end(&strm);
    }
    dlclose(z.codec.lib);
    return ok;
}

// Require a sync-flush boundary before restoring the four stripped bytes.
// One extra output byte distinguishes exactly 16 MiB from an oversized body.
static unsigned ws_inflate(ws_buffer *message) {
    ws_zlib z = {0};
    if (!ws_load(&z)) return 1011;
    z_stream strm = {0};
    ws_buffer out = {0};
    unsigned code = 1011;
    if (z.start_in(&strm, -15, ZLIB_VERSION, sizeof strm) == Z_OK) {
        strm.next_in = message->data;
        strm.avail_in = (uInt)message->len;
        for (size_t cap = 4096; ; cap *= 2) {
            if (cap > BODY_LIMIT + 1) cap = BODY_LIMIT + 1;
            if (!ws_reserve(&out, cap)) break;
            strm.next_out = out.data + strm.total_out;
            strm.avail_out = (uInt)(cap - strm.total_out);
            int rc = z.decode(&strm, Z_SYNC_FLUSH);
            if (strm.total_out > BODY_LIMIT) { code = 1009; break; }
            if (rc != Z_OK && rc != Z_BUF_ERROR) { code = 1007; break; }
            if (!strm.avail_out) continue;
            if (strm.avail_in || z.sync(&strm) != 1) { code = 1007; break; }
            strm.next_in = (Bytef *)ws_tail;
            strm.avail_in = sizeof ws_tail;
            if (z.decode(&strm, Z_SYNC_FLUSH) != Z_OK || strm.avail_in || !(strm.data_type & 128)) {
                code = 1007;
                break;
            }
            out.len = strm.total_out;
            ws_free(message);
            *message = out;
            code = 0;
            break;
        }
        z.end_in(&strm);
    }
    if (code) ws_free(&out);
    dlclose(z.codec.lib);
    return code;
}
#else
static bool ws_has_deflate(void) { return false; }
static bool ws_deflate(ws_buffer *out, const void *data, size_t n) {
    (void)out; (void)data; (void)n;
    return false;
}
static unsigned ws_inflate(ws_buffer *message) { (void)message; return 1011; }
#endif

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

typedef struct {
    size_t count;
    char values[16][128];
} ws_protocols;

static bool ws_contains(const ws_protocols *list, const char *name) {
    for (size_t i = 0; i < list->count; ++i)
        if (!strcmp(list->values[i], name)) return true;
    return false;
}

static void ws_trim(const char **begin, const char **end) {
    while (*begin < *end && (**begin == ' ' || **begin == '\t')) ++*begin;
    while (*begin < *end && ((*end)[-1] == ' ' || (*end)[-1] == '\t')) --*end;
}

// The protocol tokens are case-sensitive. Repeated request fields are one
// list. A selection in the response must be exactly one of those tokens.
static bool ws_parse_protocols(ws_protocols *list, const char *p, const char *end) {
    for (;;) {
        const char *comma = memchr(p, ',', end - p);
        const char *last = comma ? comma : end;
        ws_trim(&p, &last);
        size_t n = last - p;
        if (list->count == 16 || !n || n >= 128) return false;
        char *name = list->values[list->count];
        memcpy(name, p, n);
        name[n] = 0;
        if (!token(name) || ws_contains(list, name)) return false;
        ++list->count;
        if (!comma) return true;
        p = comma + 1;
    }
}

static const char ws_extension[] = "Sec-WebSocket-Extensions: permessage-deflate; "
    "server_no_context_takeover; client_no_context_takeover\r\n";

// Only negotiate the stateless, full-window profile. A client's optional
// window hint need not be echoed. Unsupported offers are declined.
static bool ws_deflate_profile(const char *p, const char *end, bool response) {
    unsigned seen = 0;
    for (;;) {
        const char *semi = memchr(p, ';', end - p);
        const char *last = semi ? semi : end;
        ws_trim(&p, &last);
        size_t n = last - p;
        unsigned bit;
        if (!seen && hc_name(p, n, "permessage-deflate")) bit = 1;
        else if (!seen) return false;
        else if (hc_name(p, n, "server_no_context_takeover")) bit = 2;
        else if (hc_name(p, n, "client_no_context_takeover")) bit = 4;
        else if (!response && hc_name(p, n, "client_max_window_bits")) bit = 8;
        else return false;
        if (seen & bit) return false;
        seen |= bit;
        if (!semi) return !response || (seen & 2);
        p = semi + 1;
    }
}

static bool ws_deflate_offer(const char *p, const char *end) {
    if (memchr(p, '"', end - p)) return false;
    for (;;) {
        const char *comma = memchr(p, ',', end - p);
        if (ws_deflate_profile(p, comma ? comma : end, false)) return true;
        if (!comma) return false;
        p = comma + 1;
    }
}

static const char *ws_negotiate(ws_live *io, const char *headers,
                                const ws_protocols *wanted, bool compression) {
    ws_protocols offered = {0};
    for (const char *p = headers; *p; ) {
        const char *line = strstr(p, "\r\n");
        const char *end = line ? line : p + strlen(p);
        size_t key;
        if (!hc_field(p, end - p, &key)) return "invalid WebSocket request headers";
        if (hc_name(p, key, "Sec-WebSocket-Protocol")
            && !ws_parse_protocols(&offered, p + key + 1, end))
            return "invalid WebSocket protocol offer";
        if (compression && hc_name(p, key, "Sec-WebSocket-Extensions")
            && ws_deflate_offer(p + key + 1, end)) io->compressed = true;
        if (!line) break;
        p = line + 2;
    }
    for (size_t i = 0; i < wanted->count; ++i) {
        if (ws_contains(&offered, wanted->values[i])) {
            strcpy(io->protocol, wanted->values[i]);
            return NULL;
        }
    }
    return wanted->count ? "no matching WebSocket protocol" : NULL;
}

vx_result vx_http_ws_accept(const char *request, uint64_t timeout,
                            const char *protocols, uint64_t compression) {
    if (ws_active) return vx_error("cannot upgrade inside a WebSocket callback");
    if (!timeout || timeout > WS_TIMEOUT) return vx_error("WebSocket timeout must be 1..300000 ms");
    ws_protocols wanted = {0};
    if (*protocols && !ws_parse_protocols(&wanted, protocols, protocols + strlen(protocols)))
        return vx_error("invalid WebSocket protocols");
    if (compression && !ws_has_deflate()) return vx_error("WebSocket compression unavailable");
    ws_socket *s = ws_new(timeout);
    if (!s) return vx_error("WebSocket limit reached");
    ws_live *io = s->io;
    vx_result fields = vx_http_headers(request);
    if (*fields.error) { ws_drop(s); return fields; }
    const char *error = ws_negotiate(io, fields.value, &wanted, compression);
    vx_release(fields.value);
    vx_release(fields.error);
    if (error) return ws_fail(s, error);
#ifdef VX_service
    if (*request == '@') {
        s->fd = vx_transport_upgrade(request, io->protocol, io->compressed);
        if (s->fd < 0) return ws_fail(s, "invalid WebSocket upgrade request");
        if (!hs_setup(s->fd)) return ws_fail(s, "WebSocket setup failed");
        io->can_handoff = true;
        return http_number(s->id);
    }
#endif
    char key[25];
    s->fd = hs_upgrade(request, &error, key);
    if (s->fd < 0) return ws_fail(s, error);
    char *accept = ws_accept_key(key);
    if (!accept) return ws_fail(s, "cannot create WebSocket handshake");
    char reply[640];
    int n = snprintf(reply, sizeof reply, "HTTP/1.1 101 Switching Protocols\r\n"
                     "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n"
                     "%s%s%s%s\r\n", accept, *io->protocol ? "Sec-WebSocket-Protocol: " : "",
                     io->protocol, *io->protocol ? "\r\n" : "", io->compressed ? ws_extension : "");
    free(accept);
    int64_t deadline = now_ms() + s->timeout;
    if (n < 0 || (size_t)n >= sizeof reply || !ws_write(s, reply, (size_t)n, deadline))
        return ws_io_failure(s, deadline);
    return http_number(s->id);
}

vx_result vx_http_ws_upgrade(const char *request, uint64_t timeout) {
    return vx_http_ws_accept(request, timeout, "", 0);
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

static bool ws_accepted(char *response, const char *expected, ws_live *io,
                        const ws_protocols *offered, bool compression) {
    if (strncmp(response, "HTTP/1.1 101 ", 13)) return false;
    char *end = strstr(response, "\r\n");
    if (!end || !hc_value(response, (size_t)(end - response))) return false;
    bool upgraded = false, connection = false, accepted = false;
    for (;;) {
        char *name = end + 2;
        end = strstr(name, "\r\n");
        if (!end) return false;
        if (end == name) return upgraded && connection && accepted && (!offered->count || *io->protocol);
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
        } else if (!strcasecmp(name, "Sec-WebSocket-Protocol")) {
            if (*io->protocol || !ws_contains(offered, value)) return false;
            strcpy(io->protocol, value);
        } else if (!strcasecmp(name, "Sec-WebSocket-Extensions")) {
            if (io->compressed || !compression || !ws_deflate_profile(value, last, true)) return false;
            io->compressed = true;
        } else if (!strcasecmp(name, "Content-Length") || !strcasecmp(name, "Transfer-Encoding")) {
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
static const char *ws_open(ws_socket *s, const char *url, const char *headers,
                           const char *protocols, const ws_protocols *offered, bool compression) {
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
                     "Sec-WebSocket-Key: %s\r\n%s%s%s%s%s%s\r\n", path, query ? "?" : "", query ? query : "",
                     host, port ? ":" : "", port ? port : "", key,
                     *protocols ? "Sec-WebSocket-Protocol: " : "", protocols,
                     *protocols ? "\r\n" : "", compression ? ws_extension : "",
                     headers, terminated ? "" : "\r\n");
    error = "WebSocket request headers exceed 16 KiB";
    if (n < 0 || (size_t)n >= sizeof head) goto done;

    int64_t deadline = now_ms() + s->timeout;
    error = ws_dial(s, target);
    if (error) goto done;
    error = "WebSocket handshake failed or timed out";
    if (!ws_write(s, head, (size_t)n, deadline)) goto done;
    for (size_t i = 0; i < WS_HEAD; ++i) {
        if (!ws_getchar(s, head + i, deadline)) goto done;
        if (!head[i]) { error = "invalid WebSocket handshake"; goto done; }
        if (i >= 3 && !memcmp(head + i - 3, "\r\n\r\n", 4)) {
            head[i + 1] = 0;
            error = ws_accepted(head, expected, s->io, offered, compression) ? NULL : "invalid WebSocket handshake";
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

vx_result vx_http_ws_open(const char *url, const char *headers, uint64_t timeout,
                          const char *protocols, uint64_t compression) {
    if (ws_active) return vx_error("cannot connect inside a WebSocket callback");
    if (!timeout || timeout > WS_TIMEOUT) return vx_error("WebSocket timeout must be 1..300000 ms");
    ws_protocols offered = {0};
    if (*protocols && !ws_parse_protocols(&offered, protocols, protocols + strlen(protocols)))
        return vx_error("invalid WebSocket protocols");
    if (compression && !ws_has_deflate()) return vx_error("WebSocket compression unavailable");
    ws_socket *s = ws_new(timeout);
    if (!s) return vx_error("WebSocket limit reached");
    const char *error = ws_open(s, url, headers, protocols, &offered, compression);
    return error ? ws_fail(s, error) : http_number(s->id);
}

vx_result vx_http_ws_connect(const char *url, const char *headers, uint64_t timeout) {
    return vx_http_ws_open(url, headers, timeout, "", 0);
}

vx_result vx_http_ws_protocol(const char *id) {
    ws_socket *s = ws_get(id);
    return s ? vx_ok(s->io->protocol, strlen(s->io->protocol)) : vx_error(ws_invalid);
}

vx_result vx_http_ws_compressed(const char *id) {
    ws_socket *s = ws_get(id);
    return s ? http_number(s->io->compressed) : vx_error(ws_invalid);
}

static bool ws_code(uint64_t code, bool from_client) {
    return (code >= 1000 && code <= 1003) || (code >= 1007 && code <= 1014
           && (code != 1010 || from_client)) || (code >= 3000 && code <= 4999);
}

// Build one complete frame in owned storage. Compression may have produced
// the payload in the same allocation at offset 14, hence memmove.
static size_t ws_packet(ws_socket *s, unsigned char *dst, unsigned opcode,
                        const void *buf, size_t n, bool compressed) {
    dst[0] = 0x80 | (compressed ? 0x40 : 0) | opcode;
    int extra = n < 126 ? 0 : n < 65536 ? 2 : 8;
    dst[1] = (s->client ? 0x80 : 0) | (extra == 8 ? 127 : extra == 2 ? 126 : n);
    for (int i = 0; i < extra; i++) dst[2 + i] = (unsigned char)(n >> (8 * (extra - i - 1)));
    size_t header = 2 + extra + (s->client ? 4 : 0);
    if (n) memmove(dst + header, buf, n);
    if (s->client) {
        unsigned char *mask = dst + 2 + extra;
        arc4random_buf(mask, 4);
        for (size_t i = 0; i < n; ++i) dst[header + i] ^= mask[i % 4];
    }
    return header + n;
}

static bool ws_pending(ws_live *io) {
    return io->output.len || io->reply_len;
}

// Control replies may overtake an unsent message, but never interrupt a frame.
static bool ws_pump_output(ws_socket *s, size_t *quota) {
    ws_live *io = s->io;
    while (*quota && ws_pending(io)) {
        bool reply = io->reply_len && !io->sent && (!io->closing || !io->output.len);
        unsigned char *buf = reply ? io->reply : io->output.data;
        size_t *offset = reply ? &io->reply_sent : &io->sent;
        size_t len = reply ? io->reply_len : io->output.len;
        size_t left = len - *offset;
        ssize_t n = ws_try_io(s, true, buf + *offset, left < *quota ? left : *quota);
        if (n < 0) return false;
        if (!n) break;
        *quota -= n;
        *offset += n;
        if (*offset == len) {
            *offset = 0;
            if (reply) io->reply_len = 0;
            else ws_free(&io->output);
        }
    }
    return true;
}

// Return 1 when empty, 0 when a later call can resume, -1 on I/O failure.
static int ws_flush_until(ws_socket *s, int64_t deadline) {
    while (ws_pending(s->io)) {
        size_t quota = WS_STEP;
        if (!ws_pump_output(s, &quota)) return -1;
        if (!ws_pending(s->io)) break;
        if (now_ms() >= deadline) return 0;
        if (quota && !ready(s->fd, POLLOUT, deadline)) return now_ms() < deadline ? -1 : 0;
    }
    return 1;
}

vx_result vx_http_ws_flush(const char *id, uint64_t ms) {
    ws_socket *s = ws_get(id);
    if (!s) return vx_error(ws_invalid);
    if (ws_active && ms) return vx_error("use wsFlush(id, 0) in a WebSocket callback");
    if (ms > WS_TIMEOUT) return vx_error("WebSocket wait must be 0..300000 ms");
    if (*s->io->error) return ws_fail(s, s->io->error);
    int status = ws_flush_until(s, now_ms() + ms);
    if (status < 0) return ws_fail(s, "WebSocket connection interrupted");
    return http_number(status);
}

static bool ws_enqueue(ws_socket *s, unsigned opcode, const void *buf, size_t n) {
    ws_buffer *out = &s->io->output;
    bool compressed = s->io->compressed && opcode < 8 && ws_deflate(out, buf, n);
    if (compressed) {
        buf = out->data + 14;
        n = out->len;
    } else if (!ws_reserve(out, n + 14)) {
        ws_free(out);
        return false;
    }
    out->len = ws_packet(s, out->data, opcode, buf, n, compressed);
    return true;
}

static vx_result ws_send(ws_socket *s, unsigned opcode, const void *buf, size_t n, bool queue) {
    if (!s) return vx_error(ws_invalid);
    if (s->io->closing) return vx_error("WebSocket closing");
    if (ws_active && !queue) return vx_error("use wsQueue or wsQueueBytes in a WebSocket callback");
    if (opcode == 9 && n > 125) return vx_error("WebSocket ping exceeds 125 bytes");
    if (n > BODY_LIMIT) return vx_error("WebSocket message exceeds 16 MiB");
    if (*s->io->error) return ws_fail(s, s->io->error);
    int64_t deadline = now_ms() + s->timeout;
    if (queue && s->io->output.len) return vx_error("WebSocket send queue full");
    if (!queue && ws_flush_until(s, deadline) != 1) return ws_io_failure(s, deadline);
    if (!ws_enqueue(s, opcode, buf, n)) return vx_error("WebSocket buffer limit reached");
    if (!queue && ws_flush_until(s, deadline) != 1) return ws_io_failure(s, deadline);
    return vx_ok("", 0);
}

vx_result vx_http_ws_queue(const char *id, const char *text) {
    return ws_send(ws_get(id), 1, text, vx_len(text), true);
}

vx_result vx_http_ws_queue_bytes(const char *id, const uint8_t *bytes, uint64_t n) {
    return ws_send(ws_get(id), 2, bytes, n, true);
}

vx_result vx_http_ws_send(const char *id, const char *text) {
    return ws_send(ws_get(id), 1, text, vx_len(text), false);
}

vx_result vx_http_ws_send_bytes(const char *id, const uint8_t *bytes, uint64_t n) {
    return ws_send(ws_get(id), 2, bytes, n, false);
}

vx_result vx_http_ws_ping(const char *id, const char *text) {
    return ws_send(ws_get(id), 9, text, vx_len(text), false);
}

vx_result vx_http_ws_send_binary(const char *id, const char *base64) {
    if (vx_len(base64) > 4 * ((BODY_LIMIT + 2) / 3)) return vx_error("WebSocket message exceeds 16 MiB");
    size_t n;
    unsigned char *data = http_b64_decode(base64, &n);
    if (!data) return vx_error("invalid WebSocket base64");
    vx_result result = ws_send(ws_get(id), 2, data, n, false);
    free(data);
    return result;
}

vx_result vx_http_ws_binary(const char *id) {
    ws_socket *s = ws_get(id);
    if (!s) return vx_error(ws_invalid);
    if (!s->io->last) return vx_error("no WebSocket message received yet");
    return http_number(s->io->last == 2);
}

static void ws_consume(ws_live *io) {
    ws_free(&io->message);
    io->opcode = io->fragments = 0;
    io->complete = io->inflate_message = false;
    io->probe = true;
}

static void ws_reply(ws_socket *s, unsigned opcode, const void *buf, size_t n) {
    s->io->reply_len = ws_packet(s, s->io->reply, opcode, buf, n, false);
}

// Terminal errors are retained until the caller can identify their socket.
// A close frame is best effort. Never splice it into a partially written frame.
static void ws_stop(ws_socket *s, unsigned code, const char *why) {
    ws_live *io = s->io;
    snprintf(io->error, sizeof io->error, "%s", why);
    if (!io->closing && code && !io->sent) {
        unsigned char data[2] = { code >> 8, code & 255 };
        ws_reply(s, 8, data, 2);
    }
    if (!io->sent && io->reply_len) {
        size_t quota = io->reply_len;
        ws_pump_output(s, &quota);
    }
}

static void ws_end_frame(ws_socket *s) {
    ws_live *io = s->io;
    ws_frame *f = &io->frame;
    f->active = false;
    if (f->opcode == 8) {
        unsigned char *data = f->control;
        if (f->len == 1) goto protocol;
        unsigned code = f->len ? ((unsigned)data[0] << 8) | data[1] : 0;
        if (f->len && !ws_code(code, !s->client)) goto protocol;
        if (f->len && !vx_validate_utf8(data + 2, f->len - 2, 0)) goto utf8;
        io->peer_closed = true;
        if (!io->closing) {
            char reason[48];
            snprintf(reason, sizeof reason, "WebSocket peer closed (%u)", code);
            ws_reply(s, 8, data, code == 1010 ? 0 : f->len);
            ws_stop(s, 0, code ? reason : "WebSocket peer closed");
        }
        return;
    }
    if (f->opcode == 9) ws_reply(s, 10, f->control, f->len);
    if (f->opcode >= 8 || !f->final) return;
    ws_buffer *m = &io->message;
    if (io->inflate_message) {
        unsigned code = ws_inflate(m);
        if (code) {
            ws_stop(s, code, code == 1009 ? "WebSocket message limit exceeded" :
                    code == 1011 ? "WebSocket decompression unavailable" :
                                   "invalid WebSocket compressed data");
            return;
        }
    }
    if (io->opcode == 1) {
        if (!vx_validate_utf8(m->data, m->len, 0)) goto utf8;
        if (memchr(m->data, 0, m->len)) {
            ws_stop(s, 1003, "WebSocket text contains NUL");
            return;
        }
    }
    if (io->closing) ws_consume(io);
    else io->complete = true;
    return;
protocol:
    ws_stop(s, 1002, "invalid WebSocket frame");
    return;
utf8:
    ws_stop(s, 1007, "invalid WebSocket UTF-8");
}

// Leave a partial header intact. Validate the declared size before waiting
// for the masking key, then allocate payload memory only for bytes received.
static bool ws_start_frame(ws_socket *s) {
    ws_live *io = s->io;
    size_t available = io->end - io->pos;
    if (available < 2) return false;
    const unsigned char *h = io->input + io->pos;
    unsigned opcode = h[0] & 15;
    bool final = h[0] & 128, rsv1 = h[0] & 64, masked = h[1] & 128;
    uint64_t n = h[1] & 127;
    size_t extra = n == 126 ? 2 : n == 127 ? 8 : 0;
    if ((h[0] & 48) || masked == (s->client != NULL)
        || (rsv1 && (!io->compressed || opcode == 0 || opcode >= 8))) goto protocol;
    if (opcode >= 8) {
        if (opcode > 10 || !final || n > 125) goto protocol;
    } else {
        if (opcode > 2 || (opcode == 0) != (io->opcode != 0)) goto protocol;
        if (extra) {
            if (available < 2 + extra) return false;
            n = 0;
            for (size_t i = 0; i < extra; ++i) n = (n << 8) | h[i + 2];
            if (n < 126 || (extra == 8 && (n < 65536 || (h[2] & 128)))) goto protocol;
        }
        if (n > BODY_LIMIT - io->message.len || io->fragments == 4096) {
            ws_stop(s, 1009, "WebSocket message limit exceeded");
            return false;
        }
    }
    size_t header = 2 + extra + (masked ? 4 : 0);
    if (available < header) return false;
    io->pos += header;
    io->frame = (ws_frame){ .active = true, .opcode = opcode, .len = n, .final = final };
    if (masked) memcpy(io->frame.mask, h + 2 + extra, 4);
    if (opcode < 8) {
        ++io->fragments;
        if (opcode) {
            io->opcode = opcode;
            io->inflate_message = rsv1;
        }
    }
    return true;
protocol:
    ws_stop(s, 1002, "invalid WebSocket frame");
    return false;
}

// Return false only when more bytes are needed or the socket failed.
static bool ws_parse_frame(ws_socket *s) {
    ws_live *io = s->io;
    ws_frame *f = &io->frame;
    if (!f->active && !ws_start_frame(s)) return false;
    size_t take = f->len - f->offset;
    if (take && io->pos == io->end) return false;
    if (take > io->end - io->pos) take = io->end - io->pos;
    unsigned char *dst;
    if (f->opcode >= 8) {
        dst = f->control + f->offset;
    } else {
        ws_buffer *m = &io->message;
        size_t cap = m->cap ? m->cap : 256;
        while (cap < m->len + take) cap *= 2;
        if (!ws_reserve(m, cap)) {
            ws_stop(s, 1011, "WebSocket buffer limit reached");
            return false;
        }
        dst = m->data + m->len;
        m->len += take;
    }
    const unsigned char *src = io->input + io->pos;
    if (s->client) memcpy(dst, src, take);
    else for (size_t i = 0; i < take; ++i) dst[i] = src[i] ^ f->mask[(f->offset + i) % 4];
    io->pos += take;
    f->offset += take;
    if (f->offset == f->len) ws_end_frame(s);
    return true;
}

static bool ws_event(ws_live *io) {
    return io->complete || *io->error || io->peer_closed;
}

static short ws_interest(ws_live *io) {
    if (io->reply_len || (io->handler && io->output.len)) return POLLOUT;
    return POLLIN | (io->output.len ? POLLOUT : 0);
}

// Limit work per socket, including empty frames and interleaved controls.
// True means try again before sleeping, as TLS or staging may hold more data.
static bool ws_step(ws_socket *s) {
    ws_live *io = s->io;
    if (*io->error || io->peer_closed) return false;
    size_t reads = WS_STEP, writes = WS_STEP;
    if (!ws_pump_output(s, &writes)) goto broken;
    if (io->handler && io->output.len) return false;
    for (unsigned steps = 0; steps < 128; ++steps) {
        if (ws_event(io) || io->reply_len) return false;
        if (ws_parse_frame(s)) {
            if (!ws_event(io) && io->reply_len && !ws_pump_output(s, &writes)) goto broken;
            continue;
        }
        if (ws_event(io)) return false;
        if (!reads) return true;
        size_t keep = io->end - io->pos;
        if (keep) memmove(io->input, io->input + io->pos, keep);
        io->pos = 0;
        io->end = keep;
        size_t left = sizeof io->input - keep;
        ssize_t n = ws_try_io(s, false, io->input + keep, left < reads ? left : reads);
        if (n < 0) goto broken;
        if (!n) return false;
        io->can_handoff = false;
        reads -= n;
        io->end += n;
    }
    return true;
broken:
    ws_stop(s, 0, "WebSocket connection interrupted");
    return false;
}

static bool ws_until(ws_socket *s, int64_t deadline) {
    ws_live *io = s->io;
    for (;;) {
        io->probe = ws_step(s);
        if (ws_event(io)) return true;
        if (now_ms() >= deadline) return false;
        if (!io->probe && !ready(s->fd, ws_interest(io), deadline)) {
            if (now_ms() >= deadline) return false;
            ws_stop(s, 0, "WebSocket connection interrupted");
            return true;
        }
    }
}

vx_result vx_http_ws_poll(const char *id, uint64_t ms) {
    ws_socket *s = ws_get(id);
    if (!s) return vx_error(ws_invalid);
    if (ws_active) return ms ? vx_error("cannot wait in a WebSocket callback")
                            : http_number(s->io->complete);
    if (ms > WS_TIMEOUT) return vx_error("WebSocket wait must be 0..300000 ms");
    if (!ws_until(s, now_ms() + ms)) return http_number(0);
    if (*s->io->error) return ws_fail(s, s->io->error);
    return http_number(1);
}

// Poll all descriptors in one system call. Probe new connections, staged
// frames and sockets which exhausted a work quota even if the fd is idle.
vx_result vx_http_ws_wait_any(uint64_t ms) {
    if (ws_active) return vx_error("cannot wait in a WebSocket callback");
    if (ms > WS_TIMEOUT) return vx_error("WebSocket wait must be 0..300000 ms");
    struct pollfd fds[WS_SLOTS];
    ws_socket *sockets[WS_SLOTS];
    int64_t deadline = now_ms() + ms;
    for (;;) {
        size_t count = 0;
        bool immediate = false;
        for (size_t j = 0; j < WS_SLOTS; ++j) {
            ws_socket *s = &ws_sockets[(ws_cursor + j) % WS_SLOTS];
            if (!s->id) continue;
            if (s->io->probe || ws_event(s->io)) immediate = true;
            fds[count] = (struct pollfd){s->fd, ws_interest(s->io), 0};
            sockets[count++] = s;
        }
        if (!count) break;
        int64_t left = deadline - now_ms();
        int rc = poll(fds, count, immediate || left <= 0 ? 0 : (int)left);
        if (rc < 0 && errno != EINTR) return vx_error("WebSocket poll failed");
        if (rc >= 0) for (size_t j = 0; j < count; ++j) {
            ws_socket *s = sockets[j];
            if (!fds[j].revents && !s->io->probe && !ws_event(s->io)) continue;
            s->io->probe = ws_step(s);
            if (ws_event(s->io)) {
                ws_cursor = (s - ws_sockets + 1) % WS_SLOTS;
                return http_number(s->id);
            }
        }
        if (now_ms() >= deadline) break;
    }
    return vx_ok("", 0);
}

static vx_result ws_receive(const char *id, bool blob) {
    ws_socket *s = ws_get(id);
    if (!s) return vx_error(ws_invalid);
    ws_live *io = s->io;
    if (ws_active && !io->complete) return vx_error("WebSocket callback message already consumed");
    if (!io->complete && !ws_until(s, now_ms() + s->timeout)) return ws_fail(s, "WebSocket timeout");
    if (*io->error) return ws_fail(s, io->error);
    ws_buffer *m = &io->message;
    io->last = io->opcode;
    vx_result result = blob ? vx_http_blob(m->data, m->len)
                     : io->last == 2 ? http_encoded(m->data, m->len)
                     : vx_ok((const char *)m->data, m->len);
    ws_consume(io);
    return result;
}

vx_result vx_http_ws_read(const char *id) { return ws_receive(id, false); }
vx_result vx_http_ws_read_blob(const char *id) { return ws_receive(id, true); }

vx_result vx_http_ws_abort(const char *id) {
    ws_socket *s = ws_get(id);
    if (!s) return vx_error(ws_invalid);
    ws_drop(s);
    return vx_ok("", 0);
}

vx_result vx_http_ws_handoff(const char *id, ws_handler handler) {
#ifdef VX_service
    ws_socket *s = ws_get(id);
    if (!s) return vx_error(ws_invalid);
    if (!handler || !s->io->can_handoff || ws_pending(s->io) || *s->io->error)
        return vx_error("handoff requires a fresh concurrent WebSocket upgrade with no queued output");
    // At this point only the relay descriptor and empty native state move.
    // Detach first, as the receiving thread may adopt before send returns.
    ws_socket *moved = malloc(sizeof *moved);
    if (!moved) return vx_error("WebSocket handoff allocation failed");
    *moved = *s;
    *s = (ws_socket){0};
    if (!vx_transport_handoff(moved, handler)) {
        *s = *moved;
        free(moved);
        return vx_error("WebSocket handoff unavailable or full");
    }
    return vx_ok("", 0);
#else
    (void)id; (void)handler;
    return vx_error("WebSocket handoff requires a concurrent server upgrade");
#endif
}

#ifdef VX_service
// The transport owns a single callback thread per listener. All Vela strings
// are created and released on that thread, including the new opaque id.
void vx_http_ws_adopt(void *payload, ws_handler handler) {
    ws_socket *moved = payload;
    ws_socket *s = ws_find(0);
    if (!s || !handler) ws_drop(moved);
    else {
        *s = *moved;
        s->id = http_new_id();
        s->io->handler = handler;
        s->io->can_handoff = false;
        s->io->probe = true;
    }
    free(moved);
}

uint64_t vx_http_ws_count(void) {
    uint64_t count = 0;
    for (size_t i = 0; i < WS_SLOTS; ++i)
        if (ws_sockets[i].id && ws_sockets[i].io->handler) ++count;
    return count;
}

void vx_http_ws_tick(uint64_t ms) {
    int64_t now = now_ms();
    bool any = false;
    for (size_t i = 0; i < WS_SLOTS; ++i) {
        ws_socket *s = &ws_sockets[i];
        if (!s->id) continue;
        if (s->io->closing && now >= s->io->close_by) ws_drop(s);
        else any = true;
    }
    if (ms > 10) ms = 10;
    if (!any) { poll(NULL, 0, (int)ms); return; }
    vx_result key = vx_http_ws_wait_any(ms);
    ws_socket *s = ws_get(key.value);
    if (s && s->io->complete && !*s->io->error) {
        ws_active = s->id;
        vx_result result = s->io->handler(key.value);
        // A callback must consume exactly one complete message. It can abort
        // the connection itself, in which case the slot is already cleared.
        if (s->id == ws_active && (*result.error || s->io->complete)) ws_drop(s);
        vx_release(result.value);
        vx_release(result.error);
        ws_active = 0;
        http_thread_clean();
    } else if (s) {
        ws_drop(s);
    }
    vx_release(key.value);
    vx_release(key.error);
}

void vx_http_ws_stop(void) {
    for (size_t i = 0; i < WS_SLOTS; ++i)
        if (ws_sockets[i].id) ws_drop(&ws_sockets[i]);
}
#endif

vx_result vx_http_ws_close(const char *id, uint64_t code, const char *reason) {
    ws_socket *s = ws_get(id);
    if (!s) return vx_error(ws_invalid);
    if (!ws_code(code, s->client != NULL)) return vx_error("invalid WebSocket close code");
    size_t n = vx_len(reason);
    if (n > 123) return vx_error("WebSocket close reason exceeds 123 bytes");
    ws_live *io = s->io;
    if (*io->error) return ws_fail(s, io->error);
    unsigned char data[125] = { code >> 8, code & 255 };
    memcpy(data + 2, reason, n);
    int64_t deadline = now_ms() + s->timeout;
    if (ws_active) {
        if (io->closing) return vx_error("WebSocket closing");
        if (io->complete) return vx_error("read the WebSocket callback message before closing");
        io->closing = true;
        io->close_by = deadline;
        ws_reply(s, 8, data, n + 2);
        return vx_ok("", 0);
    }
    if (ws_flush_until(s, deadline) != 1) return ws_io_failure(s, deadline);
    if (!ws_enqueue(s, 8, data, n + 2)) return ws_fail(s, "WebSocket buffer limit reached");
    if (ws_flush_until(s, deadline) != 1) return ws_io_failure(s, deadline);
    io->closing = true;
    if (io->complete) ws_consume(io);
    if (!ws_until(s, deadline)) return ws_fail(s, "WebSocket timeout");
    if (*io->error) return ws_fail(s, io->error);
    ws_drop(s);
    return vx_ok("", 0);
}
