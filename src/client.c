// A single libcurl multi loop owns the connection cache. The calling Vela
// thread drives all transfers. No background thread can access Vela strings.
enum { HC_JOBS = 32, HC_SESSIONS = 32, HC_STREAM_BUFFER = 65536 };
enum { HC_CA, HC_CERT, HC_KEY, HC_TLS_FILES };

typedef struct {
    uint64_t id;
    CURLSH *cookies;
    unsigned users;
    bool pinned;
    struct stat identity[HC_TLS_FILES];
} hc_session;

// Only the checked static addresses of the Vela callbacks survive submission.
// The option strings are borrowed for setup and copied into the job as needed.
typedef uint64_t (*hc_policy)(const char *, uint64_t, uint64_t, uint64_t, uint64_t);
typedef vx_count (*hc_resume_policy)(const char *, uint64_t, const char *, uint64_t);
typedef vx_count (*hc_client_policy)(const uint8_t *, uint64_t, const uint64_t *, uint64_t, uint64_t);
enum hc_event { HC_LINE, HC_HEADERS, HC_COMPLETE, HC_REDIRECT_FIELD, HC_PUBLISH, HC_PREFIX, HC_RETRY_DELAY };
enum { HC_FIELD = 1, HC_TRAILER, HC_LENGTH, HC_ENCODING };
typedef struct {
    uint64_t mode;
    const char *protocol, *proxy;
    uint64_t proxy_mode;
    const char *tls[HC_TLS_FILES], *etag;
    uint64_t connect_ms, timeout_ms, redirects, retries, backoff;
    hc_policy decide;
    hc_resume_policy check_resume;
    hc_client_policy policy;
    const uint64_t *parts;
    size_t part_words;
} hc_plan;

typedef struct {
    uint64_t id;
    hc_policy decide;
    hc_resume_policy check_resume;
    hc_client_policy policy;
    CURL *easy;
    bool attached, done, binary, stream, paused, drain, head_ready;
    char *url, *body, *output, *proxy;
    uint64_t *parts;
    const char *etag, *policy_error;
    char *tls[HC_TLS_FILES];
    bool tunnel, range;
    int requested, negotiated;
    uint64_t framing, retried;
    struct stat original;
    char method[33], kind[16];
    size_t size;
    struct curl_slist *fields;
    hc_session *session;
    http_transfer files;
    response data;
    char headers[HC_HEADER_LIMIT + 1];
    size_t used, total, consumed;
    long status, connect_ms, timeout_ms, redirects, retries, backoff;
    int64_t deadline, resume;
    const char *failure;
} hc_job;

static HTTP_LOCAL hc_session hc_sessions[HC_SESSIONS];
static HTTP_LOCAL hc_job hc_jobs[HC_JOBS];
static HTTP_LOCAL CURLM *hc_pool;

static hc_job *hc_get(const char *id) {
    uint64_t n = http_id(id);
    for (size_t i = 0; n && i < HC_JOBS; ++i)
        if (hc_jobs[i].id == n) return hc_jobs + i;
    return NULL;
}

static hc_session *hc_cookie_store(const char *id) {
    uint64_t n = http_id(id);
    for (size_t i = 0; n && i < HC_SESSIONS; ++i)
        if (hc_sessions[i].id == n) return hc_sessions + i;
    return NULL;
}

vx_result vx_http_session(void) {
    for (size_t i = 0; i < HC_SESSIONS; ++i) {
        hc_session *s = hc_sessions + i;
        if (s->id) continue;
        CURLSH *jar = curl_share_init();
        if (!jar) return vx_error("cannot initialize HTTP session");
        if (curl_share_setopt(jar, CURLSHOPT_SHARE, CURL_LOCK_DATA_COOKIE) != CURLSHE_OK) {
            curl_share_cleanup(jar);
            return vx_error("cannot enable HTTP cookie storage");
        }
        s->cookies = jar;
        s->id = http_new_id();
        return http_number(s->id);
    }
    return vx_error("too many HTTP sessions");
}

vx_result vx_http_clear_cookies(const char *id) {
    hc_session *s = hc_cookie_store(id);
    if (!s || s->users) return vx_error("invalid or busy HTTP session");
    CURL *easy = curl_easy_init();
    if (!easy) return vx_error("cannot initialize HTTP client");
    bool failed = curl_easy_setopt(easy, CURLOPT_SHARE, s->cookies) ||
                  curl_easy_setopt(easy, CURLOPT_COOKIELIST, "ALL");
    curl_easy_cleanup(easy);
    if (failed) return vx_error("cannot clear cookies");
    s->pinned = false;
    return vx_ok("", 0);
}

vx_result vx_http_close_session(const char *id) {
    hc_session *s = hc_cookie_store(id);
    if (!s || s->users) return vx_error("invalid or busy HTTP session");
    if (curl_share_cleanup(s->cookies) != CURLSHE_OK) return vx_error("cannot close HTTP session");
    *s = (hc_session){0};
    return vx_ok("", 0);
}

static void hc_detach(hc_job *j) {
    if (j->attached) curl_multi_remove_handle(hc_pool, j->easy);
    j->attached = false;
    if (j->easy) curl_easy_cleanup(j->easy);
    j->easy = NULL;
    j->data.easy = NULL;
}

static void hc_end_attempt(hc_job *j) {
    hc_detach(j);
    http_transfer_finish(&j->files, false);
}

static void hc_dispose(hc_job *j) {
    hc_end_attempt(j);
    if (j->session) --j->session->users;
    curl_slist_free_all(j->fields);
    free(j->body);
    free(j->parts);
    free(j->url);
    free(j->output);
    free(j->proxy);
    if (j->etag) vx_release(j->etag);
    if (j->policy_error) vx_release(j->policy_error);
    for (size_t i = 0; i < HC_TLS_FILES; ++i) free(j->tls[i]);
    free(j->data.storage);
    memset(j, 0, sizeof *j);
}

static void hc_cleanup(void) {
    for (size_t i = 0; i < HC_JOBS; ++i)
        if (hc_jobs[i].id) hc_dispose(hc_jobs + i);
    for (size_t i = 0; i < HC_SESSIONS; ++i) {
        if (hc_sessions[i].id) curl_share_cleanup(hc_sessions[i].cookies);
        hc_sessions[i] = (hc_session){0};
    }
    if (hc_pool) curl_multi_cleanup(hc_pool);
    hc_pool = NULL;
}

// A feature reported by another curl binary is not necessarily linked here.
static int hc_version(const char *s, size_t n) {
    if (n == 8 && !memcmp(s, "HTTP/1.1", 8)) return 11;
    if (n == 6 && !memcmp(s, "HTTP/2", 6)) return 20;
    if (n == 6 && !memcmp(s, "HTTP/3", 6)) return 30;
    return 0;
}

static bool hc_supported(int version) {
    const curl_version_info_data *info = curl_version_info(CURLVERSION_NOW);
    if (!info) return false;
    if (version == 11) return true;
    if (version == 20) return (info->features & CURL_VERSION_HTTP2) != 0;
#if LIBCURL_VERSION_NUM >= 0x075800
    if (version == 30)
        return info->version_num >= 0x075800 && (info->features & CURL_VERSION_HTTP3);
#endif
    return false;
}

uint64_t vx_http_supports_version(const char *version) {
    return hc_supported(hc_version(version, strlen(version)));
}

static bool hc_parse_proxy(const char *url) {
    if (!*url) return true;
    CURLU *u = curl_url();
    bool ok = u && !curl_url_set(u, CURLUPART_URL, url, CURLU_DISALLOW_USER);
    if (u) curl_url_cleanup(u);
    return ok;
}

// Cookie jars are scoped to one trust/client identity, including the default
// identity. Check file identity and change times on every attempt so a key
// rotation cannot silently inherit a previous session.
static const char *hc_check_tls(hc_job *j) {
    bool custom = j->tls[HC_CA] || j->tls[HC_CERT] || j->tls[HC_KEY];
    if (!custom && !j->session) return NULL;
    if (custom && strncasecmp(j->url, "https://", 8)) return "TLS settings require HTTPS";
    if (!!j->tls[HC_KEY] != !!j->tls[HC_CERT]) return "expected a client certificate and key";
    struct stat current[HC_TLS_FILES] = {0};
    for (size_t i = 0; i < HC_TLS_FILES; ++i) {
        if (j->tls[i] && (stat(j->tls[i], current+i) || !S_ISREG(current[i].st_mode) ||
                          current[i].st_size <= 0))
            return "expected a readable TLS certificate or key file";
        if (j->session && j->session->pinned &&
            !http_same_file(current+i, j->session->identity+i))
            return "TLS identity changed, use a separate HTTP session or clear cookies";
    }
    if (j->session && !j->session->pinned) {
        memcpy(j->session->identity, current, sizeof current);
        j->session->pinned = true;
    }
    return NULL;
}

static const char *hc_configure(hc_job *j, const hc_plan *plan) {
    j->binary = plan->mode == 1;
    j->stream = plan->mode == 2;
    j->decide = plan->decide;
    j->check_resume = plan->check_resume;
    j->policy = plan->policy;
    j->connect_ms = plan->connect_ms;
    j->timeout_ms = plan->timeout_ms;
    j->redirects = plan->redirects;
    j->retries = plan->retries;
    j->backoff = plan->backoff;
    if (*plan->protocol) {
        j->requested = hc_version(plan->protocol, strlen(plan->protocol));
        if (!hc_supported(j->requested)) return "unsupported HTTP client version";
    }
    if (plan->proxy_mode) {
        j->tunnel = plan->proxy_mode == 2;
        if (!hc_parse_proxy(plan->proxy)) return "invalid HTTP proxy";
        j->proxy = strdup(plan->proxy);
        if (!j->proxy) return "HTTP allocation failed";
    }
    for (size_t i = 0; i < HC_TLS_FILES; ++i) {
        if (*plan->tls[i] && !(j->tls[i] = strdup(plan->tls[i]))) return "HTTP allocation failed";
    }
    if (*plan->etag) j->etag = vx_copy(plan->etag, strlen(plan->etag));
    return NULL;
}

static bool hc_same_origin(const char *from, const char *to) {
    CURLU *a = curl_url(), *b = curl_url();
    bool same = a && b && !curl_url_set(a, CURLUPART_URL, from, CURLU_DISALLOW_USER) &&
                          !curl_url_set(b, CURLUPART_URL, to, CURLU_DISALLOW_USER);
    CURLUPart fields[] = {CURLUPART_SCHEME, CURLUPART_HOST, CURLUPART_PORT};
    for (int i = 0; same && i < 3; ++i) {
        char *x = NULL, *y = NULL;
        same = !curl_url_get(a, fields[i], &x, CURLU_DEFAULT_PORT) &&
               !curl_url_get(b, fields[i], &y, CURLU_DEFAULT_PORT) && !strcasecmp(x, y);
        curl_free(x);
        curl_free(y);
    }
    // A link-local IPv6 scope is separate from the host in libcurl.
    // Avoid forwarding credentials to a different interface.
    if (same) {
        char *x = NULL, *y = NULL;
        CURLUcode first = curl_url_get(a, CURLUPART_ZONEID, &x, 0);
        CURLUcode second = curl_url_get(b, CURLUPART_ZONEID, &y, 0);
        same = (first == CURLUE_NO_ZONEID && second == CURLUE_NO_ZONEID) ||
               (first == CURLUE_OK && second == CURLUE_OK && !strcmp(x, y));
        curl_free(x);
        curl_free(y);
    }
    if (a) curl_url_cleanup(a);
    if (b) curl_url_cleanup(b);
    return same;
}

static bool hc_append(hc_job *j, const char *line) {
    struct curl_slist *head = curl_slist_append(j->fields, line);
    if (!head) return false;
    j->fields = head;
    return true;
}

static const char *hc_fields(hc_job *j, const char *headers) {
    // The standalone C entry has no Vela policy callbacks. It must check
    // its own input. Bundled callers already validated every field and may
    // have appended one default Content-Type to a full caller header block.
    bool standalone = !j->decide;
    static const char *const managed[] = {"Host", "Content-Length", "Transfer-Encoding",
        "Connection", "Proxy-Authorization", "Proxy-Connection", "Trailer", "Upgrade", "TE", NULL};
    bool typed = false, auth = false;
    if (standalone && strlen(headers) > HC_HEADER_LIMIT) return "HTTP headers exceed 64 KiB";
    unsigned count = 0;
    for (const char *p = headers; *p;) {
        const char *end = strstr(p, "\r\n");
        size_t n = end ? (size_t)(end-p) : strlen(p), key;
        if (standalone) {
            if (++count > 128 || !hc_field(p, n, &key)) return "invalid or excessive HTTP headers";
            for (size_t i = 0; managed[i]; ++i)
                if (hc_name(p, key, managed[i])) return "HTTP transport controls this header";
            if (hc_name(p, key, "Content-Type")) {
                if (typed) return "conflicting HTTP Content-Type";
                typed = true;
            }
            if (hc_name(p, key, "Authorization")) {
                if (auth) return "duplicate HTTP Authorization";
                auth = true;
            }
        } else {
            const char *colon = memchr(p, ':', n);
            if (!colon || colon == p) return "invalid HTTP header";
            key = (size_t)(colon - p);
        }
        if (hc_name(p, key, "Range")) j->range = true;
        char *line = strndup(p, n);
        if (!line) return "HTTP allocation failed";
        // An empty value needs libcurl's explicit empty-header syntax.
        if (key + 1 + strspn(line+key+1, " \t") == n) {
            line[key] = ';';
            line[key+1] = 0;
        }
        bool ok = hc_append(j, line);
        free(line);
        if (!ok) return "HTTP allocation failed";
        if (!end) break;
        p = end+2;
    }
    if (j->etag) {
        char range[64], validator[1050];
        snprintf(range, sizeof range, "Range: bytes=%lld-", (long long)j->original.st_size);
        snprintf(validator, sizeof validator, "If-Range: %s", j->etag);
        if (!hc_append(j, range) || !hc_append(j, validator) || !hc_append(j, "Accept-Encoding: identity"))
            return "HTTP allocation failed";
    }
    if (standalone && !typed &&
        (j->size || !strcmp(j->method, "POST") || !strcmp(j->method, "PUT") ||
         !strcmp(j->method, "PATCH") || strcmp(j->kind, "text"))) {
        const char *type = !strcmp(j->kind, "json") ? "Content-Type: application/json" :
            !strcmp(j->kind, "form") ? "Content-Type: application/x-www-form-urlencoded" :
            !strcmp(j->kind, "text") ? "Content-Type: text/plain; charset=utf-8" :
            "Content-Type: application/octet-stream";
        if (!hc_append(j, type)) return "HTTP allocation failed";
    }
    return NULL;
}

// The policy borrows each wire buffer synchronously. A failed result owns
// its diagnostic until the job is consumed, including failures during setup.
static uint64_t hc_checked(hc_job *j, vx_count result) {
    if (*result.error) {
        if (j->policy_error) vx_release(result.error);
        else j->policy_error = result.error;
        j->failure = j->policy_error;
        return 0;
    }
    vx_release(result.error);
    return result.value;
}

static uint64_t hc_event(hc_job *j, enum hc_event event, const char *data, size_t length,
                         const uint64_t *info, size_t words) {
    return hc_checked(j, j->policy((const uint8_t *)data, length, info, words, event));
}

static const char *hc_resume_headers(hc_job *j) {
    const char *fields = vx_copy(j->headers, j->used);
    uint64_t total = hc_checked(j, j->check_resume(fields, j->status, j->etag, j->original.st_size));
    vx_release(fields);
    if (j->failure) return j->failure;
    return http_resume_position(&j->files, &j->original, total);
}

// Standalone C callers have no embedded Vela response policy.
static uint64_t hc_native_line(hc_job *j, const char *p, size_t len) {
    if (j->head_ready) return HC_TRAILER;
    if (len >= 5 && !memcmp(p, "HTTP/", 5)) {
        const char *space = memchr(p, ' ', len);
        size_t n = space ? (size_t)(space - p) : len;
        if (n == 8 && !memcmp(p, "HTTP/1.0", 8)) return 10;
        int version = hc_version(p, n);
        if (!version) j->failure = "server did not use the requested HTTP version";
        return version;
    }
    if (!len) return 0;
    size_t key;
    if (!hc_field(p, len, &key)) {
        j->failure = "invalid HTTP response header or headers exceed 64 KiB";
    } else if (hc_name(p, key, "Content-Length")) {
        if (j->framing || memchr(p, ',', len)) j->failure = "conflicting HTTP response framing";
        return HC_LENGTH;
    } else if (hc_name(p, key, "Transfer-Encoding")) {
        if (j->framing == HC_LENGTH) j->failure = "conflicting HTTP response framing";
        return HC_ENCODING;
    }
    return HC_FIELD;
}

static size_t hc_header(char *p, size_t width, size_t count, void *ctx) {
    hc_job *j = ctx;
    if (!width || count > HC_HEADER_LIMIT / width) return 0;
    size_t n = width * count, len = n;
    if (len && p[len-1] == '\n') --len;
    if (len && p[len-1] == '\r') --len;
    uint64_t state[] = {j->head_ready, j->framing};
    uint64_t line = j->policy ? hc_event(j, HC_LINE, p, len, state, 2)
                              : hc_native_line(j, p, len);
    if (j->failure) return 0;
    if (line >= 10) {
        j->data.len = j->used = 0;
        j->framing = 0;
        j->head_ready = false;
        j->status = 0;
        j->negotiated = (int)line;
        if (http_transfer_reset(&j->files)) return 0;
        return n;
    }
    if (line == HC_TRAILER) return n; // Trailers cannot reposition the download.
    if (line == HC_LENGTH || line == HC_ENCODING) j->framing = line;
    if (!line) {
        long status = 0;
        if (curl_easy_getinfo(j->easy, CURLINFO_RESPONSE_CODE, &status) != CURLE_OK) return 0;
        j->status = status;
        if (j->policy) {
            uint64_t info[] = {status, j->requested, j->negotiated, *j->output != 0, j->range, j->etag != NULL};
            uint64_t action = hc_event(j, HC_HEADERS, NULL, 0, info, 6);
            j->head_ready = action != 0;
            if (action == 2) j->failure = hc_resume_headers(j);
        } else {
            j->head_ready = status >= 200 && status <= 599;
            if (status == 101) j->failure = "unexpected HTTP protocol switch";
            if (status == 206 && *j->output && !j->range)
                j->failure = "unexpected partial HTTP download";
        }
        return j->failure ? 0 : n;
    }
    if (len + 2 > HC_HEADER_LIMIT - j->used || !vx_utf8(p, len)) {
        j->failure = "invalid HTTP response header or headers exceed 64 KiB";
        return 0;
    }
    memcpy(j->headers + j->used, p, len);
    memcpy(j->headers + j->used + len, "\r\n", 2);
    j->used += len + 2;
    return n;
}

static size_t hc_data(char *p, size_t width, size_t count, void *ctx) {
    hc_job *j = ctx;
    if (!j->stream) {
        // A retry or redirect can change the number of header bytes.
        if (!j->data.len) {
            j->data.easy = j->easy;
            j->data.prefix = j->binary ? 0 : HC_META + j->used;
        }
        return receive_body(p, width, count, &j->data);
    }
    if (!width || count > (HTTP_FILE_LIMIT - j->total) / width) {
        j->failure = "HTTP stream exceeds 1 GiB";
        return 0;
    }
    size_t n = width * count;
    if (!j->drain) {
        if (n > HC_STREAM_BUFFER - j->data.len) {
            j->paused = true;
            return CURL_WRITEFUNC_PAUSE;
        }
        if (receive_body(p, width, count, &j->data) != n) return 0;
    }
    j->total += n;
    return n;
}

static const char *hc_begin(hc_job *j) {
    long left = (long)(j->deadline - now_ms());
    if (left <= 0) return "HTTP request timed out";
    const char *tls_error = hc_check_tls(j);
    if (tls_error) return tls_error;
    CURL *easy = j->easy = curl_easy_init();
    if (!easy) return "cannot initialize HTTP client";
    j->used = j->data.len = j->total = 0;
    j->negotiated = 0;
    j->head_ready = false;
    j->resume = 0;
#define HC_SET(opt, value) do { CURLcode rc = curl_easy_setopt(easy, opt, value); \
    if (rc != CURLE_OK) return curl_easy_strerror(rc); } while (0)
    HC_SET(CURLOPT_PRIVATE, j);
    HC_SET(CURLOPT_PROTOCOLS_STR, "http,https");
    HC_SET(CURLOPT_DISALLOW_USERNAME_IN_URL, 1L);
    HC_SET(CURLOPT_URL, j->url);
    if (!j->stream) HC_SET(CURLOPT_BUFFERSIZE, 64L * 1024);
    HC_SET(CURLOPT_NOSIGNAL, 1L);
    if (j->tls[HC_CA] || j->tls[HC_CERT]) {
        // Never borrow or retain another client's authenticated connection.
        HC_SET(CURLOPT_FRESH_CONNECT, 1L);
        HC_SET(CURLOPT_FORBID_REUSE, 1L);
        HC_SET(CURLOPT_SSL_SESSIONID_CACHE, 0L);
#if LIBCURL_VERSION_NUM >= 0x075700
        if (curl_version_info(CURLVERSION_NOW)->version_num >= 0x075700)
            HC_SET(CURLOPT_CA_CACHE_TIMEOUT, 0L);
#endif
        HC_SET(CURLOPT_SSL_VERIFYPEER, 1L);
        HC_SET(CURLOPT_SSL_VERIFYHOST, 2L);
        if (j->tls[HC_CA]) HC_SET(CURLOPT_CAINFO, j->tls[HC_CA]);
        if (j->tls[HC_CERT]) {
            HC_SET(CURLOPT_SSLCERTTYPE, "PEM");
            HC_SET(CURLOPT_SSLCERT, j->tls[HC_CERT]);
            HC_SET(CURLOPT_SSLKEYTYPE, "PEM");
            HC_SET(CURLOPT_SSLKEY, j->tls[HC_KEY]);
            HC_SET(CURLOPT_KEYPASSWD, "");
        }
    }
    if (j->requested) {
        long protocol = CURL_HTTP_VERSION_1_1;
        if (j->requested == 20) protocol = CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE;
#if LIBCURL_VERSION_NUM >= 0x075800
        if (j->requested == 30) protocol = CURL_HTTP_VERSION_3ONLY;
#endif
        // A pooled connection negotiated by another job may use another version.
        HC_SET(CURLOPT_FRESH_CONNECT, 1L);
        HC_SET(CURLOPT_HTTP_VERSION, protocol);
    }
    if (j->proxy) {
        HC_SET(CURLOPT_PROXY, j->proxy);
        HC_SET(CURLOPT_NOPROXY, "");
        HC_SET(CURLOPT_HEADEROPT, (long)CURLHEADER_SEPARATE);
        HC_SET(CURLOPT_HTTPPROXYTUNNEL, j->tunnel ? 1L : 0L);
    } else HC_SET(CURLOPT_NOPROXY, "127.0.0.1,localhost,::1");
    HC_SET(CURLOPT_CONNECTTIMEOUT_MS, j->connect_ms);
    HC_SET(CURLOPT_TIMEOUT_MS, left);
    HC_SET(CURLOPT_HEADERFUNCTION, hc_header);
    HC_SET(CURLOPT_HEADERDATA, j);
    HC_SET(CURLOPT_WRITEFUNCTION, hc_data);
    HC_SET(CURLOPT_WRITEDATA, j);
    HC_SET(CURLOPT_HTTPHEADER, j->fields);
    // A paused decoder can retain the entire decompressed representation.
    // Streams deliver wire bytes so a slow reader has bounded staging space.
    if (!j->stream && !j->etag && !(j->range && *j->output)) HC_SET(CURLOPT_ACCEPT_ENCODING, "");
    HC_SET(CURLOPT_SUPPRESS_CONNECT_HEADERS, 1L);
    if (j->session) {
        HC_SET(CURLOPT_SHARE, j->session->cookies);
        HC_SET(CURLOPT_COOKIEFILE, "");
    }
    const char *err = NULL;
    if (!strcmp(j->method, "HEAD")) {
        HC_SET(CURLOPT_NOBODY, 1L);
    } else if (!strcmp(j->kind, "upload")) {
        err = http_upload(&j->files, easy, j->body);
    } else if (!strcmp(j->kind, "multipart")) {
        err = http_multipart(&j->files, easy, j->body, j->size, j->parts);
    } else if (j->size || !strcmp(j->method, "POST") || !strcmp(j->method, "PUT") ||
               !strcmp(j->method, "PATCH")) {
        HC_SET(CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t)j->size);
        HC_SET(CURLOPT_POSTFIELDS, j->body);
    }
    if (err) return err;
    HC_SET(CURLOPT_CUSTOMREQUEST, j->method);
    if (*j->output && (err = http_download(&j->files, easy, j->output))) return err;
#undef HC_SET
    CURLMcode code = curl_multi_add_handle(hc_pool, easy);
    if (code != CURLM_OK) return curl_multi_strerror(code);
    j->attached = true;
    return NULL;
}

static const char *hc_prepare(hc_job *j, const char *method, const char *url, const char *headers,
                              const char *body, const char *kind, const hc_plan *plan,
                              const char *session, const char *output, uint64_t byte_count) {
    bool bytes = !kind;
    if (bytes) kind = "bytes";
    if (strlen(method) >= sizeof j->method || strlen(kind) >= sizeof j->kind)
        return "HTTP method or body kind too long";
    const char *config_error = hc_configure(j, plan);
    if (config_error) return config_error;
    if (j->etag) {
        const char *source_error = http_resume_source(output, &j->original);
        if (source_error) return source_error;
        uint64_t prefix = j->original.st_size;
        hc_event(j, HC_PREFIX, NULL, 0, &prefix, 1);
        if (j->failure) return j->failure;
    }
    if (*session) {
        j->session = hc_cookie_store(session);
        if (!j->session) return "invalid HTTP session";
        ++j->session->users;
    }
    if ((bytes ? byte_count : vx_len(body)) > BODY_LIMIT)
        return "HTTP request exceeds 16 MiB";
    strcpy(j->method, method);
    strcpy(j->kind, kind);
    j->url = strdup(url);
    j->output = strdup(output);
    if (bytes) {
        j->size = (size_t)byte_count;
        j->body = malloc(j->size + 1);
        if (j->body && j->size) memcpy(j->body, body, j->size);
        if (j->body) j->body[j->size] = 0;
    } else {
        j->body = strdup(body);
        j->size = vx_len(body);
    }
    if (!j->url || !j->body || !j->output) return "HTTP allocation failed";
    if (!strcmp(kind, "multipart")) {
        // A retry can outlive the caller's span table. Retain offsets only,
        // relative to the job's own copy of the validated description.
        if (!plan->part_words || !plan->parts[0] || plan->parts[0] > HTTP_PART_LIMIT ||
            1 + 4 * plan->parts[0] > plan->part_words) return "invalid HTTP multipart description";
        size_t bytes_needed = (1 + 4 * plan->parts[0]) * sizeof(uint64_t);
        j->parts = malloc(bytes_needed);
        if (!j->parts) return "HTTP allocation failed";
        memcpy(j->parts, plan->parts, bytes_needed);
    }
    const char *err = hc_fields(j, headers);
    if (err) return err;
    j->deadline = now_ms() + j->timeout_ms;
    return hc_begin(j);
}

static vx_result hc_queue(const char *method, const char *url, const char *headers,
                           const char *body, const char *kind, const hc_plan *plan,
                           const char *session, const char *output, uint64_t byte_count) {
    if (!hc_pool) {
        hc_pool = curl_multi_init();
        if (!hc_pool) return vx_error("cannot initialize HTTP pool");
        bool at_exit = true;
#ifdef VX_service
        at_exit = !http_in_handler;
#endif
        if (curl_multi_setopt(hc_pool, CURLMOPT_MAXCONNECTS, (long)HC_JOBS) ||
            (at_exit && atexit(hc_cleanup))) {
            curl_multi_cleanup(hc_pool);
            hc_pool = NULL;
            return vx_error("cannot configure HTTP pool");
        }
    }
    for (size_t i = 0; i < HC_JOBS; ++i) {
        hc_job *j = hc_jobs + i;
        if (j->id) continue;
        j->id = http_new_id();
        const char *err = hc_prepare(j, method, url, headers, body, kind, plan, session, output, byte_count);
        if (!err) return http_number(j->id);
        vx_result failed = vx_error(err);
        hc_dispose(j);
        return failed;
    }
    return vx_error("too many HTTP transfers, wait or cancel one first");
}

// The structured C consumer uses the default, buffered transport. Custom
// settings and multipart descriptions require the Vela policy layer.
vx_result vx_http_queue(const char *method, const char *url, const char *headers,
                        const char *body, const char *kind, const char *options,
                        const char *session, const char *output) {
    if (*options || !token(method) || !strcasecmp(method, "CONNECT") ||
        (!strcmp(method, "HEAD") && (*body || *output || strcmp(kind, "text"))) ||
        (strcmp(kind, "text") && strcmp(kind, "json") &&
         strcmp(kind, "form") && strcmp(kind, "upload")))
        return vx_error("invalid native HTTP request");
    if (strlen(url) > HC_HEADER_LIMIT || (strncasecmp(url, "http://", 7) && strncasecmp(url, "https://", 8)))
        return vx_error("expected an http:// or https:// URL");
    if (!strcmp(kind, "json")) {
        size_t n = vx_len(body);
        if (n > BODY_LIMIT) return vx_error("HTTP request exceeds 16 MiB");
        size_t end = vx_json_scan(body, json_space(body, 0, n), 0);
        if (!end || json_space(body, end, n) != n) return vx_error("invalid JSON document");
    }
    hc_plan defaults = {0, "", "", 0, {"", "", ""}, "", 3000, 10000, 0, 0, 100, NULL, NULL, NULL, NULL, 0};
    return hc_queue(method, url, headers, body, kind, &defaults, session, output, 0);
}

vx_result vx_http_queue_native(const char *method, const char *url, const char *headers,
        const char *body, const char *kind, const char *session, const char *output,
        uint64_t mode, const char *protocol, const char *proxy, uint64_t proxy_mode,
        const char *ca, const char *cert, const char *key, const char *etag,
        uint64_t connect_ms, uint64_t timeout_ms, uint64_t redirects, uint64_t retries,
        uint64_t backoff, const uint64_t *parts, size_t part_words,
        hc_policy decide, hc_resume_policy check_resume, hc_client_policy policy) {
    hc_plan plan = {mode, protocol, proxy, proxy_mode, {ca, cert, key}, etag,
                    connect_ms, timeout_ms, redirects, retries, backoff, decide, check_resume, policy,
                    parts, part_words};
    return hc_queue(method, url, headers, body, kind, &plan, session, output, 0);
}

vx_result vx_http_queue_bytes_native(const char *method, const char *url, const char *headers,
        const uint8_t *data, uint64_t len, const char *session, const char *output,
        uint64_t mode, const char *protocol, const char *proxy, uint64_t proxy_mode,
        const char *ca, const char *cert, const char *key, const char *etag,
        uint64_t connect_ms, uint64_t timeout_ms, uint64_t redirects, uint64_t retries,
        uint64_t backoff, hc_policy decide, hc_resume_policy check_resume, hc_client_policy policy) {
    hc_plan plan = {mode, protocol, proxy, proxy_mode, {ca, cert, key}, etag,
                    connect_ms, timeout_ms, redirects, retries, backoff, decide, check_resume, policy, NULL, 0};
    return hc_queue(method, url, headers, (const char *)data, NULL, &plan, session, output, len);
}

static void hc_finish(hc_job *j, const char *error) {
    // A completed job can still be cancelled while the caller waits on a
    // different one. Keep its temporary file private until wait consumes it.
    hc_detach(j);
    j->failure = error;
    j->done = true;
}

enum { HC_FINISH, HC_RETRY, HC_FOLLOW, HC_GET };

static uint64_t hc_decision(hc_job *j, CURLcode code) {
    if (!j->decide || (!j->retries && !j->redirects)) return HC_FINISH;
    bool transient = code == CURLE_COULDNT_CONNECT || code == CURLE_COULDNT_RESOLVE_HOST ||
                     code == CURLE_SEND_ERROR || code == CURLE_RECV_ERROR || code == CURLE_GOT_NOTHING;
    const char *method = vx_copy(j->method, strlen(j->method));
    uint64_t action = j->decide(method, code == CURLE_OK ? j->status : 0, transient,
                                j->retries, j->redirects);
    vx_release(method);
    return action;
}

// A redirect to a retrieval request must discard both the entity and its
// metadata. Rebuild the list only after detaching the borrowing easy handle.
static bool hc_redirect_get(hc_job *j) {
    struct curl_slist *fields = j->fields;
    j->fields = NULL;
    strcpy(j->method, "GET");
    strcpy(j->kind, "text");
    j->size = 0;
    bool ok = true;
    for (struct curl_slist *f = fields; ok && f; f = f->next) {
        uint64_t keep = hc_event(j, HC_REDIRECT_FIELD, f->data, strlen(f->data), NULL, 0);
        if (j->failure) { ok = false; break; }
        if (!keep) continue;
        ok = hc_append(j, f->data);
    }
    curl_slist_free_all(fields);
    return ok;
}

// Redirects are explicit, bounded and same-origin, including custom headers.
// Only repeat a request automatically when the method is idempotent.
static void hc_complete(hc_job *j, CURLcode code) {
    const char *err = j->failure ? j->failure : j->data.failure;
    if (!err) err = j->files.failure;
    if (err) { hc_finish(j, err); return; }
    long status = 0;
    if (code == CURLE_OK)
        code = curl_easy_getinfo(j->easy, CURLINFO_RESPONSE_CODE, &status);
    long header_status = j->status;
    j->status = status;
    uint64_t action = hc_decision(j, code);
    if (action == HC_RETRY && j->retries) {
        int64_t now = now_ms();
        uint64_t info[] = {j->backoff, j->retried, now < j->deadline ? j->deadline - now : 0};
        uint64_t pause = hc_event(j, HC_RETRY_DELAY, j->headers, j->head_ready ? j->used : 0, info, 3);
        if (j->failure) { hc_finish(j, j->failure); return; }
        if (pause) {
            hc_end_attempt(j);
            --j->retries;
            ++j->retried;
            j->resume = now + (int64_t)(pause - 1);
            return;
        }
    }
    if (code != CURLE_OK) { hc_finish(j, curl_easy_strerror(code)); return; }
    long version = 0;
    int protocol = 0;
    if (curl_easy_getinfo(j->easy, CURLINFO_HTTP_VERSION, &version) == CURLE_OK) {
        switch (version) {
            case CURL_HTTP_VERSION_1_0: protocol = 10; break;
            case CURL_HTTP_VERSION_1_1: protocol = 11; break;
            case CURL_HTTP_VERSION_2_0: protocol = 20; break;
            case CURL_HTTP_VERSION_3: protocol = 30; break;
        }
    }
    if (j->policy) {
        uint64_t info[] = {j->head_ready, status, header_status, j->negotiated, protocol};
        hc_event(j, HC_COMPLETE, NULL, 0, info, 5);
        if (j->failure) { hc_finish(j, j->failure); return; }
    } else if (!j->head_ready || status < 200 || status > 599) {
        hc_finish(j, "invalid HTTP status");
        return;
    } else if (!protocol || protocol != j->negotiated) {
        hc_finish(j, "unexpected negotiated HTTP version");
        return;
    }
    if ((action == HC_FOLLOW || action == HC_GET) && j->redirects) {
        char *next = NULL;
        if (curl_easy_getinfo(j->easy, CURLINFO_REDIRECT_URL, &next) != CURLE_OK) {
            hc_finish(j, "invalid HTTP redirect");
            return;
        }
        if (next) {
            if (strlen(next) > HC_HEADER_LIMIT) { hc_finish(j, "HTTP redirect URL too long"); return; }
            if (!hc_same_origin(j->url, next)) { hc_finish(j, "cross-origin HTTP redirect refused"); return; }
            char *copy = strdup(next);
            if (!copy) { hc_finish(j, "HTTP allocation failed"); return; }
            hc_end_attempt(j);
            if (action == HC_GET && !hc_redirect_get(j)) {
                free(copy);
                hc_finish(j, j->failure ? j->failure : "HTTP allocation failed");
                return;
            }
            free(j->url);
            j->url = copy;
            --j->redirects;
            j->resume = now_ms();
            return;
        }
    }
    hc_finish(j, NULL);
}

static void hc_pool_error(CURLMcode code) {
    for (size_t i = 0; i < HC_JOBS; ++i) {
        hc_job *j = hc_jobs+i;
        if (j->id && !j->done) hc_finish(j, curl_multi_strerror(code));
    }
}

// Progress every submitted transfer, including those whose result the caller
// will collect later. Backoff timers never sleep past another job's deadline.
enum hc_until { HC_DONE, HC_CHUNK, HC_HEAD };

static bool hc_reached(hc_job *j, enum hc_until until) {
    return j->done || (until == HC_CHUNK && j->data.len) || (until == HC_HEAD && j->head_ready);
}

static void hc_pump(hc_job *target, enum hc_until until, int64_t stop) {
    while (!hc_reached(target, until)) {
        if (target->paused) {
            target->paused = false;
            CURLcode rc = curl_easy_pause(target->easy, CURLPAUSE_CONT);
            if (rc != CURLE_OK) { hc_finish(target, curl_easy_strerror(rc)); return; }
        }
        int64_t now = now_ms();
        for (size_t i = 0; i < HC_JOBS; ++i) {
            hc_job *j = hc_jobs + i;
            if (!j->id || j->done) continue;
            if (now >= j->deadline) { hc_finish(j, "HTTP request timed out"); continue; }
            if (!j->easy && now >= j->resume) {
                const char *err = hc_begin(j);
                if (err) hc_finish(j, err);
            }
        }
        int running;
        CURLMcode code = curl_multi_perform(hc_pool, &running);
        if (code != CURLM_OK) { hc_pool_error(code); return; }
        CURLMsg *message;
        int left;
        while ((message = curl_multi_info_read(hc_pool, &left))) {
            if (message->msg != CURLMSG_DONE) continue;
            char *ptr = NULL;
            curl_easy_getinfo(message->easy_handle, CURLINFO_PRIVATE, &ptr);
            hc_complete((hc_job *)ptr, message->data.result);
        }
        if (hc_reached(target, until)) return;
        now = now_ms();
        if (now >= target->deadline) { hc_finish(target, "HTTP request timed out"); return; }
        if (now >= stop) return;
        int64_t wake = now + 1000;
        if (wake > stop) wake = stop;
        for (size_t i = 0; i < HC_JOBS; ++i) {
            hc_job *j = hc_jobs+i;
            if (!j->id || j->done) continue;
            if (j->deadline < wake) wake = j->deadline;
            if (!j->easy && j->resume < wake) wake = j->resume;
        }
        int64_t delay = wake - now_ms();
        if (delay > 0) {
            int fds;
            code = curl_multi_poll(hc_pool, NULL, 0, (int)delay, &fds);
            if (code != CURLM_OK) { hc_pool_error(code); return; }
        }
    }
}

vx_result vx_http_poll(const char *id, uint64_t timeout) {
    hc_job *j = hc_get(id);
    if (!j) return vx_error("invalid HTTP transfer");
    if (timeout > INT_MAX) return vx_error("invalid HTTP poll timeout");
    enum hc_until until = j->stream ? HC_CHUNK : HC_DONE;
    hc_pump(j, until, now_ms() + (int64_t)timeout);
    return http_number(hc_reached(j, until));
}

vx_result vx_http_read_chunk_bytes(const char *id) {
    hc_job *j = hc_get(id);
    if (!j || !j->stream) return vx_error("invalid HTTP stream");
    hc_pump(j, HC_CHUNK, j->deadline);
    size_t n = j->data.len - j->consumed;
    vx_result result = j->failure ? vx_error(j->failure) :
                       vx_http_blob(n ? response_bytes(&j->data) + j->consumed : NULL, n);
    j->data.len = j->consumed = 0;
    if (*result.error) hc_dispose(j);
    return result;
}

vx_count vx_http_read_into(const char *id, uint8_t *data, uint64_t capacity) {
    hc_job *j = hc_get(id);
    if (!j || !j->stream) return (vx_count){0, vx_error("invalid HTTP stream").error};
    if (!capacity) return (vx_count){0, vx_error("expected a nonempty HTTP stream buffer").error};
    hc_pump(j, HC_CHUNK, j->deadline);
    if (j->failure) {
        vx_count result = {0, vx_error(j->failure).error};
        hc_dispose(j);
        return result;
    }
    size_t n = j->data.len - j->consumed;
    if (n > capacity) n = (size_t)capacity;
    if (n) memcpy(data, response_bytes(&j->data) + j->consumed, n);
    j->consumed += n;
    if (j->consumed == j->data.len) j->consumed = j->data.len = 0;
    return (vx_count){n, VX_EMPTY};
}

vx_result vx_http_cancel(const char *id) {
    hc_job *j = hc_get(id);
    if (!j) return vx_error("invalid HTTP transfer");
    hc_dispose(j);
    return vx_ok("", 0);
}

static vx_result hc_result(hc_job *j, bool head, const char *count) {
    if (j->failure) return vx_error(j->failure);
    size_t n = head ? 0 : j->data.len;
    const char *body = n ? response_bytes(&j->data) : "";
    if (count) {
        body = count;
        n = strlen(count);
    } else if (!vx_utf8(body, n)) {
        return vx_error("expected NUL-free UTF-8 response, use http.sendBinary or a file");
    }
    bool direct = n && !head && j->data.prefix == HC_META + j->used;
    char *raw = direct ? take_response(&j->data) : vx_alloc(HC_META + j->used + n);
    snprintf(raw, HC_META, "%ld %02d\r\n", j->status, j->negotiated);
    memcpy(raw+HC_META-2, j->headers, j->used);
    memcpy(raw+HC_META-2+j->used, "\r\n", 2);
    if (!direct) memcpy(raw+HC_META+j->used, body, n);
    return (vx_result){raw, VX_EMPTY};
}

vx_result vx_http_stream_head(const char *id) {
    hc_job *j = hc_get(id);
    if (!j || !j->stream) return vx_error("invalid HTTP stream");
    hc_pump(j, HC_HEAD, j->deadline);
    vx_result result = hc_result(j, true, NULL);
    if (*result.error) hc_dispose(j);
    return result;
}

// Unlike streamHead, a buffered job must finish redirects and retries before
// exposing the final headers. Only a terminal failure consumes it here.
vx_result vx_http_job_head(const char *id) {
    hc_job *j = hc_get(id);
    if (!j || j->stream || *j->output) return vx_error("expected a buffered HTTP job");
    hc_pump(j, HC_DONE, j->deadline);
    vx_result result = hc_result(j, true, NULL);
    if (*result.error) hc_dispose(j);
    return result;
}

vx_result vx_http_wait_bytes(const char *id) {
    hc_job *j = hc_get(id);
    if (!j || j->stream || *j->output) return vx_error("expected a buffered HTTP job");
    hc_pump(j, HC_DONE, j->deadline);
    vx_result result;
    if (j->failure) result = vx_error(j->failure);
    else if (j->data.len && !j->data.prefix)
        result = (vx_result){take_response(&j->data), VX_EMPTY};
    else result = vx_http_blob(response_bytes(&j->data), j->data.len);
    hc_dispose(j);
    return result;
}

vx_result vx_http_wait_into(const char *id, uint8_t *data, uint64_t capacity) {
    hc_job *j = hc_get(id);
    if (!j || j->stream || *j->output) return vx_error("expected a buffered HTTP job");
    hc_pump(j, HC_DONE, j->deadline);
    size_t n = j->data.len;
    if (!j->failure && n > capacity) j->failure = "HTTP destination buffer too small";
    char count[24];
    snprintf(count, sizeof count, "%zu", n);
    vx_result result = hc_result(j, true, count);
    if (!*result.error && n) memcpy(data, response_bytes(&j->data), n);
    hc_dispose(j);
    return result;
}

uint64_t vx_http_binary_job(const char *id) {
    hc_job *j = hc_get(id);
    return j && j->binary;
}

vx_result vx_http_wait(const char *id) {
    hc_job *j = hc_get(id);
    if (!j) return vx_error("invalid HTTP transfer");
    if (j->stream) {
        j->drain = true;
        j->data.len = 0;
    }
    hc_pump(j, HC_DONE, j->deadline);
    if (!j->done) hc_finish(j, "HTTP transfer did not complete");
    bool publish = false;
    if (!j->failure && j->files.output) {
        if (j->policy) {
            uint64_t info[] = {j->status, j->files.expected, j->files.written};
            publish = hc_event(j, HC_PUBLISH, NULL, 0, info, 3) == 1;
        } else publish = j->status >= 200 && j->status < 300;
        if (publish && j->etag) {
            j->failure = http_resume_complete(&j->files, &j->original);
            publish = !j->failure;
        }
    }
    const char *file_error = http_transfer_finish(&j->files, publish);
    if (!j->failure) j->failure = file_error;
    vx_result result = hc_result(j, false, NULL);
    hc_dispose(j);
    return result;
}
