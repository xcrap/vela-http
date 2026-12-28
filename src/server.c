// The direct listener owns sockets and buffers. direct.vel interprets wire
// sections synchronously, including later reads by a streaming handler.
// Each peer retains any pipelined bytes until its current reply completes.
enum { HS_SERVERS = 8, HS_DEFAULT_PEERS = 64, HS_PEERS = 1024, HS_FIELDS = 100, HS_BUDGET = 64 * 1024 * 1024 };
typedef uint64_t (*hs_policy)(const uint8_t *, uint64_t, uint64_t *, uint64_t, uint64_t);
enum { HS_PARSE_HEAD, HS_PARSE_SIZE, HS_PARSE_TRAILER, HS_REPLY, HS_INPUT, HS_RESTART };
// direct.vel owns phase transitions. The native side stages or delivers a
// checked span and resumes with the unconsumed suffix of the same input.
enum { HS_BUFFER = 1, HS_DELIVER, HS_HEAD_PART, HS_HEAD_END, HS_SKIP,
       HS_META_PART, HS_SIZE_END, HS_TRAILER_END };
enum { HS_PHASE = 0, HS_REMAINING = 1, HS_RECEIVED = 2,
       HS_HEADER_LIMIT = 7, HS_BODY_LIMIT, HS_STREAMING, HS_DISPATCH,
       HS_TAKEN, HS_OFFSET, HS_LINE, HS_EXPIRED, HS_FIELD_COUNT, HS_SPAN,
       HS_FLOW_WORDS = 20 };
enum { HS_READY = 6 };
typedef uint64_t (*hs_writer)(const uint8_t *, uint64_t, uint8_t *, uint64_t,
                              const uint64_t *, uint64_t, uint64_t);
enum { HS_WRITE_REPLY, HS_WRITE_CONTROL, HS_WRITE_CHUNK };
typedef struct { char *name, *value; } hs_field;
typedef struct {
    uint64_t id;
    uint64_t flow[HS_FLOW_WORDS];
    char *head, *method, *target;
    hs_field fields[HS_FIELDS];
    int count, trailers;
    char *metadata;
    bool http11, keep, chunked, responding, is_head;
    char *body;
    size_t used, capacity;
} hs_message;
typedef struct hs_peer {
    struct hs_peer **slot;
    struct hs_server *server;
    char address[INET6_ADDRSTRLEN];
    int fd;
    int64_t deadline, read_on_first;
    size_t requests, first, last;
    char input[16384];
    hs_message msg;
    // Keep storage for the two independently bounded sections on this peer.
    char sections[];
} hs_peer;
typedef struct hs_server {
    hs_policy policy;
    hs_writer writer;
    uint64_t id;
    int fd, port, cursor, max_peers;
    size_t max_headers, max_body;
    int64_t read_ms, write_ms, idle_ms;
    bool streaming, started;
    uint64_t accepted, requests, rejected, timeouts, errors;
    hs_peer *peers[HS_PEERS];
} hs_server;

static HTTP_LOCAL hs_server hs_servers[HS_SERVERS];
static HTTP_LOCAL size_t hs_reserved;
static const char hs_expired[] = "unknown or expired HTTP request";
static const char hs_closed[] = "unknown or closed HTTP server";

static hs_server *hs_find_server(const char *key) {
    uint64_t id = http_id(key);
    if (id) for (int i = 0; i < HS_SERVERS; ++i)
        if (hs_servers[i].id == id) return &hs_servers[i];
    return NULL;
}

static hs_peer *hs_find_request(const char *key) {
    uint64_t id = http_id(key);
    if (id) for (int i = 0; i < HS_SERVERS; ++i) {
        hs_server *s = &hs_servers[i];
        if (!s->id) continue;
        for (int j = 0; j < s->max_peers; ++j) {
            hs_peer *p = s->peers[j];
            if (p && p->msg.id == id) return p;
        }
    }
    return NULL;
}

static void hs_release_body(hs_peer *p) {
    hs_reserved -= p->msg.capacity;
    free(p->msg.body);
}

static bool hs_restart(hs_peer *p, bool sent) {
    hs_server *s = p->server;
    uint64_t state[] = {sent, p->msg.keep, p->requests, p->last - p->first, s->read_ms, s->idle_ms};
    uint64_t delay = s->policy((const uint8_t *)"", 0, state, 6, HS_RESTART);
    if (!delay || delay > INT_MAX || state[0] > INT_MAX) return false;
    hs_release_body(p);
    p->msg = (hs_message){
        .head = p->sections, .metadata = p->sections + s->max_headers + 1,
        .flow = {[HS_HEADER_LIMIT] = s->max_headers, [HS_BODY_LIMIT] = s->max_body,
                 [HS_STREAMING] = s->streaming}
    };
    p->deadline = now_ms() + (int64_t)delay;
    p->read_on_first = (int64_t)state[0];
    return true;
}

static void hs_drop(hs_peer *p) {
    if (p->fd >= 0) close(p->fd);
    *p->slot = NULL;
    hs_release_body(p);
    free(p);
}

static bool hs_setup(int fd) {
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) || fcntl(fd, F_SETFL, O_NONBLOCK)) return false;
#ifdef __APPLE__
    int yes = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, sizeof yes) < 0) return false;
#endif
    return true;
}

vx_result vx_http_listen(const char *address, uint64_t port) {
    if (port > 65535) return vx_error("HTTP port must be in 0..65535");
    hs_server *s = NULL;
    for (int i = 0; i < HS_SERVERS; ++i)
        if (!hs_servers[i].id) { s = &hs_servers[i]; break; }
    if (!s) return vx_error("too many HTTP servers");

    if (!*address || !strcasecmp(address, "localhost")) address = "127.0.0.1";
    struct sockaddr_in v4 = { .sin_family = AF_INET, .sin_port = htons(port) };
    struct sockaddr_in6 v6 = { .sin6_family = AF_INET6, .sin6_port = htons(port) };
    bool ipv6 = inet_pton(AF_INET6, address, &v6.sin6_addr) == 1;
    if (!ipv6 && inet_pton(AF_INET, address, &v4.sin_addr) != 1)
        return vx_error("expected an IPv4 or IPv6 listen address");
    struct sockaddr *addr = ipv6 ? (struct sockaddr *)&v6 : (struct sockaddr *)&v4;
    socklen_t len = ipv6 ? sizeof v6 : sizeof v4;
#ifdef __APPLE__
    addr->sa_len = len;
#endif
    int fd = socket(addr->sa_family, SOCK_STREAM, 0), yes = 1;
    if (fd < 0) return vx_error(strerror(errno));
    if (!hs_setup(fd) ||
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes) < 0 ||
        (ipv6 && setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &yes, sizeof yes) < 0) ||
        bind(fd, addr, len) < 0 || listen(fd, HS_DEFAULT_PEERS) < 0 ||
        getsockname(fd, addr, &len) < 0) {
        int error = errno;
        close(fd);
        return vx_error(strerror(error));
    }
    *s = (hs_server){
        .fd = fd, .max_peers = HS_DEFAULT_PEERS, .max_headers = HEADER_LIMIT, .max_body = BODY_LIMIT,
        .read_ms = CONNECTION_MS, .write_ms = CONNECTION_MS, .idle_ms = CONNECTION_MS
    };
    s->port = ntohs(ipv6 ? v6.sin6_port : v4.sin_port);
    s->id = http_new_id();
    return http_number(s->id);
}

#include "settings.c"

vx_result vx_http_port(const char *key) {
    HTTP_READ(key, "port", "");
    hs_server *s = hs_find_server(key);
    return s ? http_number(s->port) : vx_error(hs_closed);
}

vx_result vx_http_shutdown(const char *key) {
    HTTP_READ(key, "shutdown", "");
    hs_server *s = hs_find_server(key);
    if (!s) return vx_error(hs_closed);
    close(s->fd);
    for (int i = 0; i < HS_PEERS; ++i)
        if (s->peers[i]) hs_drop(s->peers[i]);
    s->id = 0;
    return vx_ok("", 0);
}

static bool hs_write(int fd, const char *data, size_t n, int64_t deadline) {
    while (n && now_ms() < deadline) {
        ssize_t sent = http_send_bytes(fd, data, n);
        if (sent < 0 && errno == EINTR) continue;
        if (sent < 0 && errno == EAGAIN && ready(fd, POLLOUT, deadline)) continue;
        if (sent <= 0) return false;
        data += sent;
        n -= (size_t)sent;
    }
    return !n;
}

// Materialize checked spans as NUL-terminated views in peer-owned storage.
// Both sections include spare space after the last byte.
static bool hs_store_field(char *data, size_t length, const uint64_t *span, hs_field *out) {
    if (!(span[0] < span[1] && span[1] < span[2] && span[2] <= span[3] && span[3] <= length))
        return false;
    data[span[1]] = 0;
    data[span[3]] = 0;
    *out = (hs_field){data + span[0], data + span[2]};
    return true;
}

// Control replies are best effort. Never stall the listener writing to a bad peer.
static bool hs_control(hs_peer *p, uint64_t status) {
    uint8_t block[160];
    uint64_t n = p->server->writer((const uint8_t *)"", 0, block, sizeof block,
                                 &status, 1, HS_WRITE_CONTROL);
    return n && n <= sizeof block && http_send_bytes(p->fd, (const char *)block, n) == (ssize_t)n;
}

// Narrow policy results only after checking the entire returned word.
static int hs_policy_status(uint64_t status) {
    if (!status) return 0;
    return status >= 400 && status <= 599 ? (int)status : 400;
}

static int hs_parse_head(hs_peer *p, size_t length) {
    hs_message *m = &p->msg;
    enum { tail = 11 + 4 * HS_FIELDS };
    uint64_t words[tail + 2];
    words[0] = p->server->max_body;
    words[1] = p->requests;
    words[tail] = p->server->streaming;
    uint64_t status = p->server->policy((const uint8_t *)m->head, length, words,
                                         sizeof words / sizeof *words, HS_PARSE_HEAD);
    if (status) return hs_policy_status(status);
    if (words[0] >= words[1] || words[1] >= length || words[2] > HS_FIELDS) return 400;
    if (words[8]) {
        struct in6_addr ip;
        if (words[8] >= words[9] || words[9] >= length) return 400;
        char saved = m->head[words[9]];
        m->head[words[9]] = 0;
        int valid = inet_pton(AF_INET6, m->head + words[8], &ip);
        m->head[words[9]] = saved;
        if (valid != 1) return 400;
    }
    m->method = m->head;
    m->target = m->head + words[0] + 1;
    m->head[words[0]] = m->head[words[1]] = 0;
    m->count = (int)words[2];
    for (int i = 0; i < m->count; ++i)
        if (!hs_store_field(m->head, length, words + 11 + i * 4, &m->fields[i])) return 400;
    ++p->requests;
    m->http11 = words[3];
    m->keep = words[4];
    m->flow[HS_REMAINING] = words[5];
    m->chunked = words[6];
    m->is_head = words[10];
    m->flow[HS_PHASE] = words[tail];
    m->flow[HS_DISPATCH] = words[tail + 1];
    m->flow[HS_FIELD_COUNT] = words[2];
    if (words[7] && !hs_control(p, 100)) return -1;
    return 0;
}

static bool hs_append(hs_message *m, const char *data, size_t n) {
    if (m->used + n > m->capacity) {
        size_t cap = m->capacity ? m->capacity : 4096;
        while (cap < m->used + n) cap *= 2;
        if (cap - m->capacity > HS_BUDGET - hs_reserved) return false;
        char *bytes = realloc(m->body, cap);
        if (!bytes) return false;
        hs_reserved += cap - m->capacity;
        m->capacity = cap;
        m->body = bytes;
    }
    memcpy(m->body + m->used, data, n);
    m->used += n;
    return true;
}

// Both storage regions are fixed at accept time. The policy supplies a copy
// offset and the source span. Bounds are checked here before pointer arithmetic.
static int hs_stage(hs_peer *p, uint64_t action, const char *input, size_t n) {
    hs_message *m = &p->msg;
    size_t offset = m->flow[HS_OFFSET], limit = p->server->max_headers;
    if (offset > limit || n > limit - offset) return 431;
    bool head = action == HS_HEAD_PART || action == HS_HEAD_END;
    char *section = head ? m->head : m->metadata;
    memcpy(section + offset, input, n);
    size_t end = offset + n;
    if (action == HS_HEAD_END) return hs_parse_head(p, end);
    if (action == HS_HEAD_PART || action == HS_META_PART) return 0;
    size_t start = m->flow[HS_LINE];
    if (start > end || end - start < 2) return 400;
    char *line = section + start;
    size_t length = end - start - 2;
    int op = action == HS_SIZE_END ? HS_PARSE_SIZE : HS_PARSE_TRAILER;
    uint64_t status = p->server->policy((const uint8_t *)line, length, m->flow, HS_FLOW_WORDS, op);
    if (status) return hs_policy_status(status);
    if (action == HS_TRAILER_END && m->flow[HS_PHASE] != HS_READY) {
        int index = m->count + m->trailers;
        if (index >= HS_FIELDS || !hs_store_field(line, length, m->flow + HS_SPAN, &m->fields[index]))
            return 400;
        ++m->trailers;
    }
    return 0;
}

// A streaming read asks for a single span. Polling stops at dispatch, even if
// the socket already supplied part of a body or a second complete request.
static int hs_consume(hs_peer *p, size_t *piece) {
    hs_message *m = &p->msg;
    while (p->first < p->last && m->flow[HS_PHASE] != HS_READY) {
        const char *input = p->input + p->first;
        size_t available = p->last - p->first;
        uint64_t action = p->server->policy((const uint8_t *)input, available,
                                             m->flow, HS_FLOW_WORDS, HS_INPUT);
        if (action < HS_BUFFER) return 400;
        if (action > HS_TRAILER_END) return hs_policy_status(action);
        size_t n = m->flow[HS_TAKEN];
        if (!n || n > available) return 400;
        p->first += n;
        if (action == HS_DELIVER) {
            if (!piece) return 400;
            *piece = n;
            return 0;
        }
        if (action == HS_BUFFER) {
            if (!hs_append(m, input, n)) return 503;
        } else if (action != HS_SKIP) {
            int error = hs_stage(p, action, input, n);
            if (error) return error;
        }
        if (!piece && m->flow[HS_DISPATCH]) return 0;
    }
    return 0;
}

static void hs_reject(hs_peer *p, int status) {
    if (status > 0) p->server->rejected++;
    if (status == 408) p->server->timeouts++;
    if (status > 0 && !p->msg.responding) hs_control(p, (uint64_t)status);
    hs_drop(p);
}

static bool hs_progress(hs_peer *p) {
    if (p->first == p->last) {
        ssize_t n = recv(p->fd, p->input, sizeof p->input, 0);
        if (n < 0 && (errno == EAGAIN || errno == EINTR)) return false;
        if (n <= 0) { hs_drop(p); return false; }
        p->first = 0;
        p->last = (size_t)n;
    }
    if (p->read_on_first) {
        p->deadline = now_ms() + p->read_on_first;
        p->read_on_first = 0;
    }
    int error = hs_consume(p, NULL);
    if (error) { hs_reject(p, error); return false; }
    return p->msg.flow[HS_DISPATCH] != 0;
}

static vx_result hs_poll(const char *key, int64_t deadline, hs_policy policy, hs_writer writer) {
    hs_server *s = hs_find_server(key);
    if (!s) return vx_error(hs_closed);
    s->policy = policy;
    s->writer = writer;
    s->started = true;
    int count = s->max_peers;
    bool first = true;
    for (;;) {
        // poll counts even fd=-1 entries against the process descriptor
        // limit. Keep a dense array in round-robin order. The listener only
        // needs a position when at least one peer slot is free.
        struct pollfd fds[HS_PEERS];
        hs_peer *pending[HS_PEERS];
        int used = 0;
        hs_peer **slot = NULL;
        int64_t now = now_ms();
        int timeout = -1;
        for (int n = 0; n < count; ++n) {
            int i = (s->cursor + n) % count;
            hs_peer *p = s->peers[i];
            if (p && p->msg.id) continue;  // The caller holds this request.
            if (p && p->deadline <= now) {
                hs_reject(p, hs_policy_status(p->msg.flow[HS_EXPIRED]));
                p = NULL;
            }
            if (!p) {
                slot = &s->peers[i];
                continue;
            }
            fds[used] = (struct pollfd){p->fd, POLLIN, 0};
            pending[used++] = p;
            int wait = p->first != p->last ? 0 : (int)(p->deadline - now);
            if (timeout < 0 || timeout > wait) timeout = wait;
        }
        if (!slot && timeout < 0) return vx_error("respond to outstanding HTTP requests first");
        if (deadline >= 0) {
            if (!first && now >= deadline) return vx_ok("", 0);
            int left = now >= deadline ? 0 : (int)(deadline - now);
            if (timeout < 0 || timeout > left) timeout = left;
        }
        first = false;
        if (slot) fds[used] = (struct pollfd){s->fd, POLLIN, 0};
        if (poll(fds, used + (slot != NULL), timeout) < 0) {
            if (errno == EINTR) continue;
            return vx_error(strerror(errno));
        }
        if (slot && fds[used].revents) {
            struct sockaddr_storage remote;
            socklen_t len = sizeof remote;
            int fd = accept(s->fd, (struct sockaddr *)&remote, &len);
            if (fd < 0) {
                if (errno != EAGAIN && errno != EINTR && errno != ECONNABORTED)
                    return vx_error(strerror(errno));
            } else {
                hs_peer *p = hs_setup(fd) ? calloc(1, sizeof *p + 2 * (s->max_headers + 1)) : NULL;
                if (!p) { close(fd); return vx_error("HTTP connection setup failed"); }
                p->fd = fd;
                p->slot = slot;
                p->server = s;
                const void *address = remote.ss_family == AF_INET
                    ? (const void *)&((struct sockaddr_in *)&remote)->sin_addr
                    : (const void *)&((struct sockaddr_in6 *)&remote)->sin6_addr;
                if (!inet_ntop(remote.ss_family, address, p->address, sizeof p->address)) {
                    close(fd);
                    free(p);
                    return vx_error("cannot read HTTP peer address");
                }
                if (!hs_restart(p, true)) {
                    hs_drop(p);
                    return vx_error("invalid HTTP connection settings");
                }
                s->accepted++;
                *slot = p;
                // A zero-duration poll can still consume immediately available bytes.
                fds[used] = (struct pollfd){fd, POLLIN, POLLIN};
                pending[used++] = p;
            }
        }
        for (int i = 0; i < used; ++i) {
            hs_peer *p = pending[i];
            if (!fds[i].revents && p->first == p->last) continue;
            if (p->deadline <= now_ms()) continue;
            if (hs_progress(p)) {
                s->cursor = (int)(p->slot - s->peers + 1) % count;
                s->requests++;
                p->msg.id = http_new_id();
                return http_number(p->msg.id);
            }
        }
    }
}

vx_result vx_http_accept(const char *key, hs_policy policy, hs_writer writer) {
    return hs_poll(key, -1, policy, writer);
}

vx_result vx_http_accept_for(const char *key, uint64_t timeout_ms, hs_policy policy, hs_writer writer) {
    if (timeout_ms > INT_MAX) return vx_error("HTTP poll duration exceeds 2147483647 ms");
    return hs_poll(key, now_ms() + (int64_t)timeout_ms, policy, writer);
}

vx_result vx_http_protocol(const char *key) {
    HTTP_READ(key, "protocol", "");
    hs_peer *p = hs_find_request(key);
    if (!p) return vx_error(hs_expired);
    return vx_ok(p->msg.http11 ? "HTTP/1.1" : "HTTP/1.0", 8);
}

vx_result vx_http_method(const char *key) {
    HTTP_READ(key, "method", "");
    hs_peer *p = hs_find_request(key);
    return p ? vx_ok(p->msg.method, strlen(p->msg.method)) : vx_error(hs_expired);
}

vx_result vx_http_target(const char *key) {
    HTTP_READ(key, "target", "");
    hs_peer *p = hs_find_request(key);
    return p ? vx_ok(p->msg.target, strlen(p->msg.target)) : vx_error(hs_expired);
}

vx_result vx_http_header(const char *key, const char *name) {
    HTTP_READ(key, "header", name);
    hs_peer *p = hs_find_request(key);
    if (!p) return vx_error(hs_expired);
    if (!token(name)) return vx_error("invalid HTTP header name");
    for (int i = 0; i < p->msg.count; ++i) {
        hs_field f = p->msg.fields[i];
        if (!strcasecmp(f.name, name)) return vx_ok(f.value, strlen(f.value));
    }
    return vx_ok("", 0);
}

static vx_result hs_fields(const char *key, bool trailers, bool raw) {
    HTTP_READ(key, raw ? "rawHeaders" : trailers ? "trailers" : "headers", "");
    hs_peer *p = hs_find_request(key);
    if (!p) return vx_error(hs_expired);
    if (trailers && p->msg.flow[HS_PHASE] != HS_READY)
        return vx_error("finish reading the request body before trailers");
    hs_field *fields = p->msg.fields + (trailers ? p->msg.count : 0);
    int count = trailers ? p->msg.trailers : p->msg.count;
    // Normalizing whitespace adds at most one space per field.
    char buf[HC_HEADER_LIMIT + HS_FIELDS + 1];
    size_t n = 0;
    for (int i = 0; i < count; ++i) {
        hs_field f = fields[i];
        int written = snprintf(buf + n, sizeof buf - n, "%s%s: %s", i ? "\r\n" : "", f.name, f.value);
        if (written < 0 || (size_t)written >= sizeof buf - n) return vx_error("HTTP field list too large");
        n += (size_t)written;
    }
    return raw ? vx_http_blob(buf, n) : vx_ok(buf, n);
}

static vx_result hs_raw_headers(const char *key) { return hs_fields(key, false, true); }
vx_result vx_http_headers(const char *key) { return hs_fields(key, false, false); }
vx_result vx_http_trailers(const char *key) { return hs_fields(key, true, false); }

#include "incoming.c"

vx_result vx_http_body(const char *key) {
    HTTP_READ(key, "body", "");
    hs_peer *p = hs_find_request(key);
    if (p && p->server->streaming) return vx_error("use http.bodyChunk on a streaming listener");
    return p ? vx_ok(p->msg.body ? p->msg.body : "", p->msg.used) : vx_error(hs_expired);
}

static vx_result hs_complete(hs_peer *p, bool sent) {
    if (!sent) p->server->errors++;
    if (!hs_restart(p, sent)) hs_drop(p);
    return sent ? vx_ok("", 0) : vx_error("HTTP response write failed or timed out");
}

static vx_result hs_respond(const char *key, uint64_t status, const char *headers,
                            const char *body, size_t n, bool stream) {
    if (body) { HTTP_WRITE(key, stream ? "start" : "respond", status, headers, body, n); }
    hs_peer *p = hs_find_request(key);
    if (!p) return vx_error(hs_expired);
    uint64_t words[] = {status, n, stream, p->msg.is_head, p->msg.http11, !body,
                        p->msg.keep, p->msg.flow[HS_PHASE] == HS_READY, p->msg.responding};
    switch (p->server->policy((const uint8_t *)headers, vx_len(headers), words, 9, HS_REPLY)) {
        case 0: break;
        case 1: return vx_error("HTTP reply already started");
        case 2: return vx_error("expected final HTTP status in 200..599");
        case 3: return vx_error("invalid or reserved HTTP response header");
        case 4: return vx_error("expected a HEAD request");
        case 5: return vx_error("HTTP response exceeds 16 MiB");
        case 6: return vx_error("this HTTP status requires an empty body");
        case 7: return vx_error("streaming needs HTTP/1.1 and a response body");
        default: return vx_error("invalid HTTP response");
    }
    uint8_t block[HEADER_LIMIT + 256];
    uint64_t state[] = {status, n, words[0], words[1], p->msg.http11, words[6]};
    uint64_t written = p->server->writer((const uint8_t *)headers, vx_len(headers), block,
                                       sizeof block, state, 6, HS_WRITE_REPLY);
    if (!written || written > sizeof block) return vx_error("HTTP response headers too large");
    p->msg.keep = words[6];
    if (status >= 500) p->server->errors++;
    int64_t deadline = now_ms() + p->server->write_ms;
    if (!hs_write(p->fd, (const char *)block, written, deadline)) return hs_complete(p, false);
    if (stream) {
        p->msg.responding = true;
        return vx_ok("", 0);
    }
    return hs_complete(p, p->msg.is_head || hs_write(p->fd, body, n, deadline));
}

vx_result vx_http_respond(const char *key, uint64_t status, const char *headers, const char *body) {
    return hs_respond(key, status, headers, body, vx_len(body), false);
}

vx_result vx_http_head_length(const char *key, uint64_t status, const char *headers,
                              uint64_t length) {
#ifdef VX_service
    char size[24];
    int n = snprintf(size, sizeof size, "%llu", (unsigned long long)length);
    HTTP_WRITE(key, "headLength", status, headers, size, (size_t)n);
#endif
    return hs_respond(key, status, headers, NULL, length, false);
}

vx_result vx_http_respond_bytes(const char *key, uint64_t status, const char *headers,
                                const uint8_t *body, size_t n) {
    return hs_respond(key, status, headers, n ? (const char *)body : "", n, false);
}

vx_result vx_http_start(const char *key, uint64_t status, const char *headers) {
    return hs_respond(key, status, headers, "", 0, true);
}

static vx_result hs_send_chunk(hs_peer *p, const char *data, uint64_t n) {
    char frame[32];
    uint64_t count = p->server->writer((const uint8_t *)"", 0, (uint8_t *)frame, sizeof frame,
                                     &n, 1, HS_WRITE_CHUNK);
    if (count < 5 || count > sizeof frame) return hs_complete(p, false);
    int64_t deadline = now_ms() + p->server->write_ms;
    if (!n) return hs_complete(p, hs_write(p->fd, frame, count, deadline));
    if (!hs_write(p->fd, frame, count - 2, deadline) ||
        !hs_write(p->fd, data, n, deadline) ||
        !hs_write(p->fd, frame + count - 2, 2, deadline)) return hs_complete(p, false);
    return vx_ok("", 0);
}

static vx_result hs_chunk(const char *key, const char *data, size_t n) {
    HTTP_WRITE(key, "chunk", 0, "", data, n);
    hs_peer *p = hs_find_request(key);
    if (!p) return vx_error(hs_expired);
    if (!p->msg.responding) return vx_error("start the HTTP stream first");
    if (!n) return vx_ok("", 0);
    if (n > BODY_LIMIT) return vx_error("HTTP chunk exceeds 16 MiB");
    return hs_send_chunk(p, data, n);
}

vx_result vx_http_chunk(const char *key, const char *data) {
    return hs_chunk(key, data, vx_len(data));
}

vx_result vx_http_chunk_bytes(const char *key, const uint8_t *data, size_t n) {
    return hs_chunk(key, (const char *)data, n);
}

vx_result vx_http_finish(const char *key) {
    HTTP_WRITE(key, "finish", 0, "", "", 0);
    hs_peer *p = hs_find_request(key);
    if (!p) return vx_error(hs_expired);
    if (!p->msg.responding) return vx_error("start the HTTP stream first");
    return hs_send_chunk(p, NULL, 0);
}

// A successful upgrade consumes the HTTP handle. On validation failure the
// application can still send an ordinary HTTP error response.
static bool ws_accept_request(const char *, const char *, const char *, const char *);
static int hs_upgrade(const char *key, const char **error, char client_key[25]) {
    hs_peer *p = hs_find_request(key);
    if (!p) { *error = hs_expired; return -1; }
    hs_message *m = &p->msg;
    *error = "invalid WebSocket upgrade request";
    if (m->responding || m->flow[HS_PHASE] != HS_READY || !m->http11 || strcmp(m->method, "GET") ||
        m->chunked || m->flow[HS_RECEIVED] || p->first != p->last) return -1;
    const char *names[] = {"Upgrade", "Connection", "Sec-WebSocket-Version", "Sec-WebSocket-Key"};
    const char *values[4] = {0};
    for (int i = 0; i < m->count; ++i) {
        hs_field f = m->fields[i];
        for (int j = 0; j < 4; ++j) {
            if (strcasecmp(f.name, names[j])) continue;
            if (values[j]) return -1;
            values[j] = f.value;
        }
    }
    for (int j = 0; j < 4; ++j) if (!values[j]) values[j] = "";
    if (strlen(values[3]) != 24 ||
        !ws_accept_request(values[0], values[1], values[2], values[3])) return -1;
    memcpy(client_key, values[3], 25);
    int fd = p->fd;
    p->fd = -1;
    hs_drop(p);
    *error = NULL;
    return fd;
}
