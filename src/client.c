// A single libcurl multi loop owns the connection cache. The calling Vela
// thread drives all transfers. No background thread can access Vela strings.
enum { HC_JOBS = 32, HC_SESSIONS = 32, HC_STREAM_BUFFER = 65536 };

typedef struct {
    uint64_t id;
    CURLSH *cookies;
    unsigned users;
} hc_session;

typedef struct {
    uint64_t id;
    CURL *easy;
    bool attached, done, binary, stream, paused, drain, head_ready;
    char *url, *body, *output;
    char method[33], kind[16];
    size_t size;
    struct curl_slist *fields;
    hc_session *session;
    http_transfer files;
    response data;
    char headers[HC_HEADER_LIMIT + 1];
    size_t used, total;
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
    return failed ? vx_error("cannot clear cookies") : vx_ok("", 0);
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
    free(j->url);
    free(j->output);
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

static bool hc_options(hc_job *j, const char *s) {
    if (!strncmp(s, "binary ", 7)) { j->binary = true; s += 7; }
    else if (!strncmp(s, "stream ", 7)) { j->stream = true; s += 7; }
    if (!*s) s = "3000,10000,0,0,100";
    long *items[] = {&j->connect_ms, &j->timeout_ms, &j->redirects, &j->retries, &j->backoff};
    const long limits[] = {300000, 3600000, 10, 5, 60000};
    for (int i = 0; i < 5; ++i) {
        if (*s < '0' || *s > '9') return false;
        long value = 0;
        while (*s >= '0' && *s <= '9') {
            value = value * 10 + *s++ - '0';
            if (value > limits[i]) return false;
        }
        if (*s != (i == 4 ? 0 : ',')) return false;
        if (i != 4) ++s;
        *items[i] = value;
    }
    return j->connect_ms && j->timeout_ms;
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
    static const char *const managed[] = {"Host", "Content-Length", "Transfer-Encoding",
        "Connection", "Proxy-Authorization", "Proxy-Connection", "Trailer", "Upgrade", "TE", NULL};
    bool typed = false, auth = false;
    if (strlen(headers) > HC_HEADER_LIMIT) return "HTTP headers exceed 64 KiB";
    unsigned count = 0;
    for (const char *p = headers; *p;) {
        const char *end = strstr(p, "\r\n");
        size_t n = end ? (size_t)(end-p) : strlen(p), key;
        if (++count > 128 || !hc_field(p, n, &key)) return "invalid or excessive HTTP headers";
        for (size_t i = 0; managed[i]; ++i)
            if (hc_name(p, key, managed[i])) return "HTTP transport controls this header";
        if (hc_name(p, key, "Content-Type")) {
            if (typed || !strcmp(j->kind, "multipart")) return "conflicting HTTP Content-Type";
            typed = true;
        }
        if (hc_name(p, key, "Authorization")) {
            if (auth) return "duplicate HTTP Authorization";
            auth = true;
        }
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
    if (!typed && strcmp(j->kind, "multipart") &&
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

static size_t hc_header(char *p, size_t width, size_t count, void *ctx) {
    hc_job *j = ctx;
    if (!width || count > HC_HEADER_LIMIT / width) return 0;
    size_t n = width * count;
    if (n >= 5 && !memcmp(p, "HTTP/", 5)) {
        j->data.len = j->used = 0;
        j->head_ready = false;
        j->status = 0;
        if (http_transfer_reset(&j->files)) return 0;
        return n;
    }
    size_t len = n;
    if (len && p[len-1] == '\n') --len;
    if (len && p[len-1] == '\r') --len;
    if (!len) {
        long status = 0;
        if (curl_easy_getinfo(j->easy, CURLINFO_RESPONSE_CODE, &status) != CURLE_OK) return 0;
        j->status = status;
        j->head_ready = status >= 200 && status <= 599;
        return n;
    }
    // A trailer cannot replace or introduce an original response header.
    if (j->head_ready) return n;
    size_t key;
    if (len + 2 > HC_HEADER_LIMIT - j->used || !hc_field(p, len, &key) || !vx_utf8(p, len)) {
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
            j->data.prefix = j->binary ? 0 : 7 + j->used;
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
    CURL *easy = j->easy = curl_easy_init();
    if (!easy) return "cannot initialize HTTP client";
    j->used = j->data.len = j->total = 0;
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
    HC_SET(CURLOPT_NOPROXY, "127.0.0.1,localhost,::1");
    HC_SET(CURLOPT_CONNECTTIMEOUT_MS, j->connect_ms);
    HC_SET(CURLOPT_TIMEOUT_MS, left);
    HC_SET(CURLOPT_HEADERFUNCTION, hc_header);
    HC_SET(CURLOPT_HEADERDATA, j);
    HC_SET(CURLOPT_WRITEFUNCTION, hc_data);
    HC_SET(CURLOPT_WRITEDATA, j);
    HC_SET(CURLOPT_HTTPHEADER, j->fields);
    // A paused decoder can retain the entire decompressed representation.
    // Streams deliver wire bytes so a slow reader has bounded staging space.
    if (!j->stream) HC_SET(CURLOPT_ACCEPT_ENCODING, "");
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
        err = http_multipart(&j->files, easy, j->body);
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
                              const char *body, const char *kind, const char *options,
                              const char *session, const char *output) {
    if (!token(method) || strlen(method) >= sizeof j->method || !strcasecmp(method, "CONNECT"))
        return "expected an HTTP method other than CONNECT";
    if (strlen(url) > HC_HEADER_LIMIT || (strncasecmp(url, "http://", 7) && strncasecmp(url, "https://", 8)))
        return "expected an http:// or https:// URL";
    if (!hc_options(j, options)) return "invalid HTTP options or timeout";
    if ((j->stream || j->binary) && *output) return "choose one HTTP response destination";
    if (j->stream && (j->redirects || j->retries)) return "streams cannot redirect or retry";
    if (*output && !strcmp(method, "HEAD")) return "cannot download a HEAD response";
    if (*session) {
        j->session = hc_cookie_store(session);
        if (!j->session) return "invalid HTTP session";
        ++j->session->users;
    }
    if (strcmp(kind, "text") && strcmp(kind, "json") && strcmp(kind, "base64") &&
        strcmp(kind, "form") && strcmp(kind, "upload") && strcmp(kind, "multipart"))
        return "unknown HTTP body kind";
    if (!strcmp(method, "HEAD") && (*body || strcmp(kind, "text"))) return "HEAD cannot send a body";
    if (vx_len(body) > (!strcmp(kind, "base64") ? 4 * ((BODY_LIMIT + 2) / 3) : BODY_LIMIT))
        return "HTTP request exceeds 16 MiB";
    if (!strcmp(kind, "json")) {
        size_t n = vx_len(body);
        size_t end = vx_json_scan(body, json_space(body, 0, n), 0);
        if (!end || json_space(body, end, n) != n) return "invalid JSON document";
    }
    strcpy(j->method, method);
    strcpy(j->kind, kind);
    j->url = strdup(url);
    j->output = strdup(output);
    if (!strcmp(kind, "base64")) {
        j->body = (char *)http_b64_decode(body, &j->size);
        if (!j->body || j->size > BODY_LIMIT) return "invalid or oversized HTTP base64 body";
    } else {
        j->body = strdup(body);
        j->size = vx_len(body);
    }
    if (!j->url || !j->body || !j->output) return "HTTP allocation failed";
    const char *err = hc_fields(j, headers);
    if (err) return err;
    j->deadline = now_ms() + j->timeout_ms;
    return hc_begin(j);
}

vx_result vx_http_queue(const char *method, const char *url, const char *headers,
                        const char *body, const char *kind, const char *options,
                        const char *session, const char *output) {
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
        const char *err = hc_prepare(j, method, url, headers, body, kind, options, session, output);
        if (!err) return http_number(j->id);
        hc_dispose(j);
        return vx_error(err);
    }
    return vx_error("too many HTTP transfers, wait or cancel one first");
}

static void hc_finish(hc_job *j, const char *error) {
    // A completed job can still be cancelled while the caller waits on a
    // different one. Keep its temporary file private until wait consumes it.
    hc_detach(j);
    j->failure = error;
    j->done = true;
}

static bool hc_transient(CURLcode code, long status) {
    if (code != CURLE_OK)
        return code == CURLE_COULDNT_CONNECT || code == CURLE_COULDNT_RESOLVE_HOST ||
               code == CURLE_SEND_ERROR || code == CURLE_RECV_ERROR || code == CURLE_GOT_NOTHING;
    return status == 408 || status == 429 || status == 500 || status == 502 ||
           status == 503 || status == 504;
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
        size_t key = strcspn(f->data, ":;");
        if (!strncasecmp(f->data, "Content-", 8) || hc_name(f->data, key, "Expect") ||
            hc_name(f->data, key, "Digest") || hc_name(f->data, key, "Repr-Digest")) continue;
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
    j->status = status;
    bool safe = !strcmp(j->method, "GET") || !strcmp(j->method, "HEAD");
    bool idempotent = safe || !strcmp(j->method, "PUT") || !strcmp(j->method, "DELETE") ||
                      !strcmp(j->method, "OPTIONS");
    if (j->retries && idempotent && hc_transient(code, status)) {
        hc_end_attempt(j);
        --j->retries;
        j->resume = now_ms() + j->backoff;
        j->backoff *= 2;
        return;
    }
    if (code != CURLE_OK) { hc_finish(j, curl_easy_strerror(code)); return; }
    if (status < 100 || status > 599) { hc_finish(j, "invalid HTTP status"); return; }
    if (j->redirects && (status == 301 || status == 302 || status == 303 ||
                         status == 307 || status == 308)) {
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
            if (((status == 303 && strcmp(j->method, "HEAD")) ||
                 ((status == 301 || status == 302) && !strcmp(j->method, "POST"))) &&
                !hc_redirect_get(j)) {
                free(copy);
                hc_finish(j, "HTTP allocation failed");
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

vx_result vx_http_read_chunk(const char *id) {
    hc_job *j = hc_get(id);
    if (!j || !j->stream) return vx_error("invalid HTTP stream");
    hc_pump(j, HC_CHUNK, j->deadline);
    vx_result result = j->failure ? vx_error(j->failure) : http_encoded(response_bytes(&j->data), j->data.len);
    j->data.len = 0;
    if (*result.error) hc_dispose(j);
    return result;
}

vx_result vx_http_cancel(const char *id) {
    hc_job *j = hc_get(id);
    if (!j) return vx_error("invalid HTTP transfer");
    hc_dispose(j);
    return vx_ok("", 0);
}

static vx_result hc_result(hc_job *j, bool head) {
    if (j->failure) return vx_error(j->failure);
    size_t n = head ? 0 : j->data.len;
    const char *body = n ? response_bytes(&j->data) : "";
    char *encoded = NULL;
    if (j->binary) {
        encoded = http_b64_encode(body, n);
        if (!encoded) return vx_error("HTTP allocation failed");
        body = encoded;
        n = strlen(body);
    } else if (!vx_utf8(body, n)) {
        return vx_error("expected NUL-free UTF-8 response, use http.sendBinary or a file");
    }
    bool direct = n && !j->binary && j->data.prefix == 7 + j->used;
    char *raw = direct ? take_response(&j->data) : vx_alloc(7 + j->used + n);
    snprintf(raw, 6, "%ld\r\n", j->status);
    memcpy(raw+5, j->headers, j->used);
    memcpy(raw+5+j->used, "\r\n", 2);
    if (!direct) memcpy(raw+7+j->used, body, n);
    free(encoded);
    return (vx_result){raw, VX_EMPTY};
}

vx_result vx_http_stream_head(const char *id) {
    hc_job *j = hc_get(id);
    if (!j || !j->stream) return vx_error("invalid HTTP stream");
    hc_pump(j, HC_HEAD, j->deadline);
    vx_result result = hc_result(j, true);
    if (*result.error) hc_dispose(j);
    return result;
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
    bool publish = !j->failure && j->status >= 200 && j->status < 300;
    const char *file_error = http_transfer_finish(&j->files, publish);
    if (!j->failure) j->failure = file_error;
    vx_result result = hc_result(j, false);
    hc_dispose(j);
    return result;
}
