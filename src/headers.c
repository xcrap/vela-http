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

vx_result vx_http_add_header(const char *list, const char *name, const char *value) {
    const char *err = hc_lookup(list, NULL, NULL, NULL);
    if (err) return vx_error(err);
    size_t a = vx_len(list), b = vx_len(name), c = vx_len(value);
    if (!token(name) || !hc_value(value, c)) return vx_error("invalid HTTP header");
    bool separate = a && (a < 2 || memcmp(list + a - 2, "\r\n", 2));
    if (b > HC_HEADER_LIMIT || c > HC_HEADER_LIMIT ||
        a + b + c + (separate ? 4 : 2) > HC_HEADER_LIMIT) return vx_error("HTTP headers exceed 64 KiB");
    size_t n = a + b + c + (separate ? 4 : 2);
    char *s = vx_alloc(n);
    snprintf(s, n+1, "%s%s%s: %s", list, separate ? "\r\n" : "", name, value);
    return (vx_result){ s, VX_EMPTY };
}

// A successful Result owns a complete immutable response. Splitting it never
// relies on a current request, a process-global "last status" or a live socket.
static const char *hc_boundary(const char *s) {
    if (vx_len(s) < 7 || s[0] < '1' || s[0] > '5' || s[1] < '0' || s[1] > '9' ||
        s[2] < '0' || s[2] > '9' || s[3] != '\r' || s[4] != '\n') return NULL;
    return strstr(s + 3, "\r\n\r\n");
}

uint64_t vx_http_status_code(const char *s) {
    return hc_boundary(s) ? (s[0]-'0')*100 + (s[1]-'0')*10 + s[2]-'0' : 0;
}

const char *vx_http_response_headers(const char *s) {
    const char *end = hc_boundary(s);
    return end && end > s+5 ? vx_copy(s+5, (size_t)(end-(s+5))) : VX_EMPTY;
}

const char *vx_http_response_body(const char *s) {
    const char *end = hc_boundary(s);
    return end ? vx_copy(end+4, vx_len(s) - (size_t)(end+4-s)) : VX_EMPTY;
}
