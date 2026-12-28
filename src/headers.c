// Header lists use CRLF between fields. Never interpret a value supplied to
// addHeader as another field. The transport owns hop-by-hop framing.
enum { HC_HEADER_LIMIT = 65536 };

static bool hc_value(const char *p, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        unsigned char c = p[i];
        if ((c < 32 && c != '\t') || c == 127) return false;
    }
    return true;
}

static bool hc_field(const char *s, size_t n, size_t *key) {
    const char *colon = memchr(s, ':', n);
    if (!colon || colon == s) return false;
    *key = (size_t)(colon - s);
    for (size_t i = 0; i < *key; ++i) {
        unsigned char c = s[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || (c && strchr("!#$%&'*+-.^_`|~", c))) continue;
        return false;
    }
    return hc_value(colon+1, n - *key - 1);
}

static bool hc_name(const char *s, size_t n, const char *name) {
    return n == strlen(name) && !strncasecmp(s, name, n);
}

// Keep the native lookup ABI for C callers. Vela uses fields.vel.
static const char *hc_lookup(const char *list, const char *name, const char **value, size_t *size) {
    if (strlen(list) > HC_HEADER_LIMIT) return "HTTP headers exceed 64 KiB";
    for (const char *p = list; *p;) {
        const char *end = strstr(p, "\r\n");
        size_t n = end ? (size_t)(end - p) : strlen(p), key;
        if (!hc_field(p, n, &key)) return "invalid HTTP header";
        if (name && !*value && hc_name(p, key, name)) {
            const char *v = p + key + 1, *last = p + n;
            while (v < last && (*v == ' ' || *v == '\t')) ++v;
            while (last > v && (last[-1] == ' ' || last[-1] == '\t')) --last;
            *value = v;
            *size = (size_t)(last - v);
        }
        if (!end) break;
        p = end + 2;
    }
    return NULL;
}

vx_result vx_http_find_header(const char *list, const char *name) {
    if (!token(name)) return vx_error("invalid HTTP header name");
    const char *value = NULL;
    size_t size = 0;
    const char *err = hc_lookup(list, name, &value, &size);
    if (err) return vx_error(err);
    return value ? vx_ok(value, size) : vx_error("missing HTTP header");
}

// The immutable envelope starts with "200 11\r\n" for HTTP/1.1. Protocol
// metadata lives on the status line so an origin header cannot override it.
// Retain support for the original three-digit status line as well.
enum { HC_META = 10 }; // status line plus CRLF after the last header

static const char *hc_boundary(const char *s, size_t *offset) {
    size_t n = vx_len(s);
    if (n < 7 || s[0] < '1' || s[0] > '5' || s[1] < '0' || s[1] > '9' ||
        s[2] < '0' || s[2] > '9') return NULL;
    size_t end = 3;
    if (s[3] == ' ') {
        if (n < HC_META || !((s[4] == '1' && (s[5] == '0' || s[5] == '1')) ||
            ((s[4] == '2' || s[4] == '3') && s[5] == '0'))) return NULL;
        end = 6;
    }
    if (s[end] != '\r' || s[end+1] != '\n') return NULL;
    if (offset) *offset = end + 2;
    return strstr(s + end, "\r\n\r\n");
}

uint64_t vx_http_status_code(const char *s) {
    return hc_boundary(s, NULL) ? (s[0]-'0')*100 + (s[1]-'0')*10 + s[2]-'0' : 0;
}

const char *vx_http_response_version(const char *s) {
    if (!hc_boundary(s, NULL) || s[3] != ' ') return VX_EMPTY;
    if (s[4] == '1') return vx_copy(s[5] == '0' ? "HTTP/1.0" : "HTTP/1.1", 8);
    return vx_copy(s[4] == '2' ? "HTTP/2" : "HTTP/3", 6);
}

const char *vx_http_response_headers(const char *s) {
    size_t offset;
    const char *end = hc_boundary(s, &offset);
    return end && end > s+offset ? vx_copy(s+offset, (size_t)(end-(s+offset))) : VX_EMPTY;
}

const char *vx_http_response_body(const char *s) {
    const char *end = hc_boundary(s, NULL);
    return end ? vx_copy(end+4, vx_len(s) - (size_t)(end+4-s)) : VX_EMPTY;
}
