// Native HTTP/1 server. A single poll loop owns the sockets; only the Vela
// caller handles requests. Each peer can have one outstanding request. Bytes
// read past its end remain with that peer until the reply has been sent.
enum { HS_SERVERS = 8, HS_DEFAULT_PEERS = 64, HS_PEERS = 1024, HS_FIELDS = 100, HS_BUDGET = 64 * 1024 * 1024 };
typedef struct { char *name, *value; } hs_field;
typedef struct {
    uint64_t id;
    enum { HS_HEAD, HS_LENGTH, HS_SIZE, HS_DATA, HS_CRLF, HS_TRAILERS, HS_READY } state;
    char *head, *method, *target;
    hs_field fields[HS_FIELDS];
    int count, trailers;
    char *metadata;
    size_t max_headers, max_body, received;
    size_t meta_len, line_start, meta_total;
    bool http11, keep, chunked, responding;
    char *body;
    size_t used, capacity, remaining, chunk_count;
} hs_message;
typedef struct hs_peer {
    struct hs_peer **slot;
    struct hs_server *server;
    char address[INET6_ADDRSTRLEN];
    int fd;
    int64_t deadline;
    size_t requests, first, last;
    char input[16384];
    hs_message msg;
    // Keep storage for the two independently bounded sections on this peer.
    char sections[];
} hs_peer;
typedef struct hs_server {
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

static void hs_clear(hs_peer *p) {
    hs_reserved -= p->msg.capacity;
    free(p->msg.body);
    hs_server *s = p->server;
    p->msg = (hs_message){
        .head = p->sections, .metadata = p->sections + s->max_headers + 1,
        .max_headers = s->max_headers, .max_body = s->max_body
    };
    p->deadline = now_ms() + (p->requests && p->first == p->last ? s->idle_ms : s->read_ms);
}

static void hs_drop(hs_peer *p) {
    if (p->fd >= 0) close(p->fd);
    *p->slot = NULL;
    hs_clear(p);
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

static bool hs_split(char *line, hs_field *out) {
    size_t length = strlen(line), key;
    if (!hc_field(line, length, &key)) return false;
    line[key] = 0;
    char *value = line + key + 1;
    value += strspn(value, " \t");
    char *p = line + length;
    while (p > value && (p[-1] == ' ' || p[-1] == '\t')) *--p = 0;
    *out = (hs_field){line, value};
    return true;
}

static bool hs_host(const char *host) {
    const char *port;
    if (*host == '[') {
        const char *end = strchr(++host, ']');
        struct in6_addr ip;
        char addr[INET6_ADDRSTRLEN];
        if (!end || end - host >= (long)sizeof addr) return false;
        memcpy(addr, host, end - host);
        addr[end - host] = 0;
        if (inet_pton(AF_INET6, addr, &ip) != 1) return false;
        port = end + 1;
    } else {
        const char *names = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._";
        size_t n = strspn(host, names);
        if (!n || n > 254) return false;
        port = host + n;
    }
    if (!*port) return true;
    if (*port++ != ':' || !*port) return false;
    unsigned n = 0;
    for (; *port; ++port) {
        if (*port < '0' || *port > '9') return false;
        n = n * 10 + (*port - '0');
        if (n > 65535) return false;
    }
    return true;
}

static bool hs_close_requested(const char *list) {
    while (*list) {
        list += strspn(list, " \t,");
        size_t n = strcspn(list, ",");
        const char *next = list + n;
        while (n && (list[n-1] == ' ' || list[n-1] == '\t')) --n;
        if (n == 5 && !strncasecmp(list, "close", 5)) return true;
        list = next;
    }
    return false;
}

// Only accept unambiguous framing. The caller closes on any parse error;
// rejected bytes can never become the next request.
static int hs_parse_head(hs_peer *p) {
    hs_message *m = &p->msg;
    char *line = strstr(m->head, "\r\n");
    if (!line) return 400;
    *line = 0;
    m->method = m->head;
    char *target = strchr(m->head, ' ');
    if (!target) return 400;
    *target++ = 0;
    m->target = target;
    char *version = strchr(target, ' ');
    if (!version) return 400;
    *version++ = 0;
    if (!token(m->method)) return 400;
    if (!strcmp(m->method, "CONNECT")) return 501;
    if (*target != '/' && (strcmp(target, "*") || strcmp(m->method, "OPTIONS"))) return 400;
    for (const unsigned char *t = (unsigned char *)target; *t; ++t)
        if (*t <= 32 || *t >= 127 || *t == '#') return 400;
    m->http11 = !strcmp(version, "HTTP/1.1");
    if (!m->http11 && strcmp(version, "HTTP/1.0")) return 400;
    ++p->requests;
    m->keep = m->http11 && p->requests < 100;
    bool host = false, size = false, chunked = false, expect = false;
    for (line += 2; strncmp(line, "\r\n", 2); ) {
        char *end = strstr(line, "\r\n");
        if (!end) return 400;
        if (m->count == HS_FIELDS) return 431;
        *end = 0;
        hs_field *f = &m->fields[m->count++];
        if (!hs_split(line, f)) return 400;
        const char *v = f->value;
        if (!strcasecmp(f->name, "Host")) {
            if (host || !hs_host(v)) return 400;
            host = true;
        } else if (!strcasecmp(f->name, "Content-Length")) {
            if (size || chunked || !*v) return 400;
            size = true;
            for (; *v; ++v) {
                if (*v < '0' || *v > '9') return 400;
                m->remaining = m->remaining * 10 + (*v - '0');
                if (m->remaining > m->max_body) return 413;
            }
        } else if (!strcasecmp(f->name, "Transfer-Encoding")) {
            if (size || chunked || !m->http11 || strcasecmp(v, "chunked")) return 400;
            chunked = true;
        } else if (!strcasecmp(f->name, "Connection")) {
            if (hs_close_requested(v)) m->keep = false;
        } else if (!strcasecmp(f->name, "Expect")) {
            if (expect || !m->http11 || strcasecmp(v, "100-continue")) return 417;
            expect = true;
        }
        line = end + 2;
    }
    if (m->http11 && !host) return 400;
    m->chunked = chunked;
    m->state = chunked ? HS_SIZE : m->remaining ? HS_LENGTH : HS_READY;
    if (expect && m->state != HS_READY) {
        const char reply[] = "HTTP/1.1 100 Continue\r\n\r\n";
        if (http_send_bytes(p->fd, reply, sizeof reply - 1) != sizeof reply - 1) return -1;
    }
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

static bool hs_framing(const char *name) {
    return !strcasecmp(name, "Connection") || !strcasecmp(name, "Keep-Alive") ||
           !strcasecmp(name, "Content-Length") || !strcasecmp(name, "Transfer-Encoding") ||
           !strcasecmp(name, "Trailer") || !strcasecmp(name, "TE") ||
           !strcasecmp(name, "Upgrade") || !strcasecmp(name, "Proxy-Connection");
}

// Extensions are syntactically checked and ignored. Keep quoted semicolons
// and escapes inside their value, even when the size line arrived in parts.
static bool hs_extensions(const char *p) {
    const char *chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&'*+-.^_`|~";
    while (*p) {
        p += strspn(p, " \t");
        if (*p++ != ';') return false;
        p += strspn(p, " \t");
        size_t n = strspn(p, chars);
        if (!n) return false;
        p += n;
        const char *eq = p + strspn(p, " \t");
        if (*eq != '=') continue;
        p = eq + 1;
        p += strspn(p, " \t");
        if (*p != '"') {
            n = strspn(p, chars);
            if (!n) return false;
            p += n;
        } else {
            ++p;
            while (*p && *p != '"') {
                if (*p == '\\' && !*++p) return false;
                ++p;
            }
            if (!*p++) return false;
        }
    }
    return true;
}

static int hs_size(hs_message *m, const char *line) {
    size_t n = strspn(line, "0123456789abcdefABCDEF");
    if (!n || n > 16 || !hc_value(line + n, strlen(line + n)) || !hs_extensions(line + n)) return 400;
    for (size_t i = 0; i < n; ++i) {
        unsigned char c = line[i];
        unsigned value = c <= '9' ? c - '0' : (c | 32) - 'a' + 10;
        m->remaining = m->remaining * 16 + value;
        if (m->remaining > m->max_body - m->received) return 413;
    }
    if (m->remaining && ++m->chunk_count > 65536) return 413;
    m->state = m->remaining ? HS_DATA : HS_TRAILERS;
    return 0;
}

// Never merge trailers into the initial header list. Disallow framing,
// routing and credential fields even when a caller requests trailers.
static int hs_trailer(hs_message *m, char *line) {
    if (!*line) { m->state = HS_READY; return 0; }
    if (m->count + m->trailers == HS_FIELDS) return 431;
    hs_field *f = &m->fields[m->count + m->trailers++];
    if (!hs_split(line, f)) return 400;
    const char *name = f->name;
    if (hs_framing(name) || !strcasecmp(name, "Host") || !strcasecmp(name, "Expect") ||
        !strcasecmp(name, "Cookie") || !strcasecmp(name, "Authorization") ||
        !strcasecmp(name, "Proxy-Authorization") || !strncasecmp(name, "Content-", 8)) return 400;
    return 0;
}

static int hs_metadata(hs_message *m, unsigned char c) {
    if (!c) return 400;
    if (++m->meta_total > 1024 * 1024) return 413;
    if (m->meta_len == m->max_headers) return 431;
    m->metadata[m->meta_len++] = c;
    if (m->meta_len - m->line_start < 2 || memcmp(m->metadata + m->meta_len - 2, "\r\n", 2)) return 0;
    m->metadata[m->meta_len - 2] = 0;
    char *line = m->metadata + m->line_start;
    if (m->state == HS_SIZE) {
        m->meta_len = 0;
        return hs_size(m, line);
    }
    if (m->state == HS_CRLF) {
        if (*line) return 400;
        m->meta_len = 0;
        m->state = HS_SIZE;
        return 0;
    }
    m->line_start = m->meta_len;
    return hs_trailer(m, line);
}

// Advance only over new bytes. The fixed header and chunk-size counters are
// independent of the body storage, including when a CRLF spans two reads.
static int hs_consume(hs_peer *p) {
    hs_message *m = &p->msg;
    while (p->first < p->last && m->state != HS_READY) {
        if (m->state == HS_LENGTH || m->state == HS_DATA) {
            // A streaming caller takes the payload directly from input.
            if (p->server->streaming) return 0;
            size_t n = p->last - p->first;
            if (n > m->remaining) n = m->remaining;
            if (!hs_append(m, p->input + p->first, n)) return 503;
            p->first += n;
            m->received += n;
            m->remaining -= n;
            if (!m->remaining) m->state = m->state == HS_LENGTH ? HS_READY : HS_CRLF;
            continue;
        }
        unsigned char c = p->input[p->first++];
        if (m->state == HS_HEAD) {
            if (!c) return 400;
            m->head[m->used++] = c;
            if (m->used >= 4 && !memcmp(m->head + m->used - 4, "\r\n\r\n", 4)) {
                m->head[m->used] = 0;
                m->used = 0;
                int error = hs_parse_head(p);
                if (error || p->server->streaming) return error;
            } else if (m->used == m->max_headers) return 431;
        } else {
            int error = hs_metadata(m, c);
            if (error) return error;
        }
    }
    return 0;
}

static const char *hs_reason(int status) {
    switch (status) {
        case 200: return "OK";
        case 201: return "Created";
        case 202: return "Accepted";
        case 206: return "Partial Content";
        case 204: return "No Content";
        case 205: return "Reset Content";
        case 301: return "Moved Permanently";
        case 302: return "Found";
        case 303: return "See Other";
        case 304: return "Not Modified";
        case 307: return "Temporary Redirect";
        case 308: return "Permanent Redirect";
        case 400: return "Bad Request";
        case 401: return "Unauthorized";
        case 403: return "Forbidden";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 406: return "Not Acceptable";
        case 412: return "Precondition Failed";
        case 416: return "Range Not Satisfiable";
        case 408: return "Request Timeout";
        case 413: return "Content Too Large";
        case 417: return "Expectation Failed";
        case 422: return "Unprocessable Content";
        case 429: return "Too Many Requests";
        case 431: return "Request Header Fields Too Large";
        case 500: return "Internal Server Error";
        case 501: return "Not Implemented";
        case 503: return "Service Unavailable";
        default: return "";
    }
}

static void hs_reject(hs_peer *p, int status) {
    if (status > 0) p->server->rejected++;
    if (status == 408) p->server->timeouts++;
    // Best effort only. Never stall the event loop writing to a bad peer.
    if (status > 0 && !p->msg.responding) {
        char reply[160];
        int n = snprintf(reply, sizeof reply,
            "HTTP/1.1 %d %s\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            status, hs_reason(status));
        http_send_bytes(p->fd, reply, (size_t)n);
    }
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
    if (p->requests && p->msg.state == HS_HEAD && !p->msg.used)
        p->deadline = now_ms() + p->server->read_ms;
    int error = hs_consume(p);
    if (error) { hs_reject(p, error); return false; }
    return p->msg.state == HS_READY || (p->server->streaming && p->msg.state != HS_HEAD);
}

static vx_result hs_poll(const char *key, int64_t deadline) {
    hs_server *s = hs_find_server(key);
    if (!s) return vx_error(hs_closed);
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
                hs_reject(p, p->msg.state == HS_HEAD && !p->msg.used ? 0 : 408);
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
                hs_clear(p);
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

vx_result vx_http_accept(const char *key) { return hs_poll(key, -1); }

vx_result vx_http_accept_for(const char *key, uint64_t timeout_ms) {
    if (timeout_ms > INT_MAX) return vx_error("HTTP poll duration exceeds 2147483647 ms");
    return hs_poll(key, now_ms() + (int64_t)timeout_ms);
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

static vx_result hs_fields(const char *key, bool trailers) {
    HTTP_READ(key, trailers ? "trailers" : "headers", "");
    hs_peer *p = hs_find_request(key);
    if (!p) return vx_error(hs_expired);
    if (trailers && p->msg.state != HS_READY)
        return vx_error("finish reading the request body before trailers");
    hs_field *fields = p->msg.fields + (trailers ? p->msg.count : 0);
    int count = trailers ? p->msg.trailers : p->msg.count;
    // Normalizing whitespace adds at most one space per field.
    char buf[HC_HEADER_LIMIT + HS_FIELDS + 1];
    size_t n = 0;
    for (int i = 0; i < count; ++i) {
        hs_field f = fields[i];
        n += snprintf(buf + n, sizeof buf - n, "%s%s: %s", i ? "\r\n" : "", f.name, f.value);
    }
    return vx_ok(buf, n);
}

vx_result vx_http_headers(const char *key) { return hs_fields(key, false); }
vx_result vx_http_trailers(const char *key) { return hs_fields(key, true); }

#include "incoming.c"

vx_result vx_http_body(const char *key) {
    HTTP_READ(key, "body", "");
    hs_peer *p = hs_find_request(key);
    if (p && p->server->streaming) return vx_error("use http.bodyChunk on a streaming listener");
    return p ? vx_ok(p->msg.body ? p->msg.body : "", p->msg.used) : vx_error(hs_expired);
}

vx_result vx_http_body64(const char *key) {
    HTTP_READ(key, "body64", "");
    hs_peer *p = hs_find_request(key);
    if (p && p->server->streaming) return vx_error("use http.bodyChunk on a streaming listener");
    return p ? http_encoded(p->msg.body, p->msg.used) : vx_error(hs_expired);
}

static bool hs_output_fields(const char *headers) {
    if (vx_len(headers) > HEADER_LIMIT) return false;
    char buf[HEADER_LIMIT + 1];
    memcpy(buf, headers, vx_len(headers) + 1);
    int count = 0;
    for (char *line = buf; *line; ) {
        char *end = strstr(line, "\r\n");
        if (end) *end = 0;
        hs_field field;
        if (++count > HS_FIELDS || !hs_split(line, &field)) return false;
        if (hs_framing(field.name)) return false;
        if (!end) break;
        line = end + 2;
    }
    return true;
}

static vx_result hs_complete(hs_peer *p, bool sent) {
    if (!sent) p->server->errors++;
    if (sent && p->msg.keep) hs_clear(p);
    else hs_drop(p);
    return sent ? vx_ok("", 0) : vx_error("HTTP response write failed or timed out");
}

static vx_result hs_respond(const char *key, uint64_t status, const char *headers,
                            const char *body, size_t n, bool stream) {
    if (body) { HTTP_WRITE(key, stream ? "start" : "respond", status, headers, body, n); }
    hs_peer *p = hs_find_request(key);
    if (!p) return vx_error(hs_expired);
    if (p->msg.responding) return vx_error("HTTP reply already started");
    if (status < 200 || status > 599) return vx_error("expected final HTTP status in 200..599");
    if (!hs_output_fields(headers)) return vx_error("invalid or reserved HTTP response header");
    bool head = !strcmp(p->msg.method, "HEAD");
    if (!body && !head) return vx_error("expected a HEAD request");
    if (body && n > BODY_LIMIT) return vx_error("HTTP response exceeds 16 MiB");
    if ((status == 204 || status == 205 || status == 304) && (n || stream))
        return vx_error("this HTTP status requires an empty body");
    if (stream && (head || !p->msg.http11)) return vx_error("streaming needs HTTP/1.1 and a response body");

    // An early reply must never interpret an unread body as a new request.
    if (p->msg.state != HS_READY) p->msg.keep = false;
    if (status >= 500) p->server->errors++;
    char frame[64] = "";
    if (stream) strcpy(frame, "Transfer-Encoding: chunked\r\n");
    else if (status != 204 && status != 304)
        snprintf(frame, sizeof frame, "Content-Length: %zu\r\n", n);
    size_t h = vx_len(headers);
    bool eol = !h || (h >= 2 && !strcmp(headers + h - 2, "\r\n"));
    char block[HEADER_LIMIT + 256];
    int written = snprintf(block, sizeof block, "HTTP/1.%d %d %s\r\n%s%s%sConnection: %s\r\n\r\n",
                           p->msg.http11, (int)status, hs_reason((int)status), headers,
                           eol ? "" : "\r\n", frame, p->msg.keep ? "keep-alive" : "close");
    int64_t deadline = now_ms() + p->server->write_ms;
    if (!hs_write(p->fd, block, (size_t)written, deadline)) return hs_complete(p, false);
    if (stream) {
        p->msg.responding = true;
        return vx_ok("", 0);
    }
    return hs_complete(p, head || hs_write(p->fd, body, n, deadline));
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

vx_result vx_http_respond64(const char *key, uint64_t status, const char *headers, const char *encoded) {
    if (vx_len(encoded) > 4 * ((BODY_LIMIT + 2) / 3)) return vx_error("HTTP response exceeds 16 MiB");
    size_t n;
    unsigned char *body = http_b64_decode(encoded, &n);
    if (!body) return vx_error("invalid base64 HTTP response");
    vx_result result = hs_respond(key, status, headers, (char *)body, n, false);
    free(body);
    return result;
}

vx_result vx_http_start(const char *key, uint64_t status, const char *headers) {
    return hs_respond(key, status, headers, "", 0, true);
}

static vx_result hs_chunk(const char *key, const char *data, size_t n) {
    HTTP_WRITE(key, "chunk", 0, "", data, n);
    hs_peer *p = hs_find_request(key);
    if (!p) return vx_error(hs_expired);
    if (!p->msg.responding) return vx_error("start the HTTP stream first");
    if (!n) return vx_ok("", 0);
    if (n > BODY_LIMIT) return vx_error("HTTP chunk exceeds 16 MiB");
    char size[32];
    int written = snprintf(size, sizeof size, "%zx\r\n", n);
    int64_t deadline = now_ms() + p->server->write_ms;
    if (!hs_write(p->fd, size, (size_t)written, deadline) ||
        !hs_write(p->fd, data, n, deadline) || !hs_write(p->fd, "\r\n", 2, deadline))
        return hs_complete(p, false);
    return vx_ok("", 0);
}

vx_result vx_http_chunk(const char *key, const char *data) {
    return hs_chunk(key, data, vx_len(data));
}

vx_result vx_http_chunk_bytes(const char *key, const uint8_t *data, size_t n) {
    return hs_chunk(key, (const char *)data, n);
}

vx_result vx_http_chunk64(const char *key, const char *encoded) {
    if (vx_len(encoded) > 4 * ((BODY_LIMIT + 2) / 3)) return vx_error("HTTP chunk exceeds 16 MiB");
    size_t n;
    unsigned char *data = http_b64_decode(encoded, &n);
    if (!data) return vx_error("invalid base64 HTTP chunk");
    vx_result result = hs_chunk(key, (char *)data, n);
    free(data);
    return result;
}

vx_result vx_http_finish(const char *key) {
    HTTP_WRITE(key, "finish", 0, "", "", 0);
    hs_peer *p = hs_find_request(key);
    if (!p) return vx_error(hs_expired);
    if (!p->msg.responding) return vx_error("start the HTTP stream first");
    return hs_complete(p, hs_write(p->fd, "0\r\n\r\n", 5, now_ms() + p->server->write_ms));
}

// A successful upgrade consumes the HTTP handle. On validation failure the
// application can still send an ordinary HTTP error response.
static bool ws_accept_request(const char *, const char *, const char *, const char *);
static int hs_upgrade(const char *key, const char **error, char client_key[25]) {
    hs_peer *p = hs_find_request(key);
    if (!p) { *error = hs_expired; return -1; }
    hs_message *m = &p->msg;
    *error = "invalid WebSocket upgrade request";
    if (m->responding || m->state != HS_READY || !m->http11 || strcmp(m->method, "GET") ||
        m->chunked || m->received || p->first != p->last) return -1;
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
