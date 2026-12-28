// Included by http.c. File handles belong to one transfer attempt. libcurl
// borrows the streams until the client resets or releases the easy handle.
#include <sys/stat.h>

enum { HTTP_FILE_LIMIT = 1024 * 1024 * 1024, HTTP_PART_LIMIT = 64 };

uint64_t vx_http_max_path_bytes(void) { return PATH_MAX; }

typedef struct http_input {
    struct http_input *next;
    FILE *stream;
    curl_off_t size, offset;
    const char **failure;
} http_input;

typedef struct {
    curl_mime *mime;
    http_input *inputs;
    FILE *output;
    const char *destination, *failure;
    char *temporary;
    size_t written, total_input, expected;
} http_transfer;

static const char *http_open_input(http_transfer *t, const char *path) {
    // Refuse links and special files. Opening non-blocking also handles a
    // named pipe with no writer before fstat can reject it.
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return "cannot open HTTP upload file";
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size < 0) {
        close(fd);
        return "expected a regular HTTP upload file";
    }
    if ((uint64_t)st.st_size > HTTP_FILE_LIMIT - t->total_input) {
        close(fd);
        return "HTTP upload files exceed 1 GiB";
    }
    http_input *input = calloc(1, sizeof *input);
    if (!input || !(input->stream = fdopen(fd, "rb"))) {
        free(input);
        close(fd);
        return "cannot initialize HTTP upload stream";
    }
    input->size = st.st_size;
    input->failure = &t->failure;
    input->next = t->inputs;
    t->inputs = input;
    t->total_input += st.st_size;
    return NULL;
}

static size_t http_file_read(char *buf, size_t width, size_t count, void *ctx) {
    http_input *input = ctx;
    if (!width || !count) return 0;
    size_t remaining = (size_t)(input->size - input->offset);
    size_t n = count > remaining / width ? remaining : count * width;
    if (n && fread(buf, 1, n, input->stream) != n) {
        *input->failure = "HTTP upload file changed or could not be read";
        return CURL_READFUNC_ABORT;
    }
    input->offset += n;
    return n;
}

static int http_file_seek(void *ctx, curl_off_t offset, int origin) {
    http_input *input = ctx;
    curl_off_t base;
    switch (origin) {
        case SEEK_SET: base = 0; break;
        case SEEK_CUR: base = input->offset; break;
        case SEEK_END: base = input->size; break;
        default: return CURL_SEEKFUNC_FAIL;
    }
    if (offset < -base || offset > input->size - base ||
        fseeko(input->stream, base + offset, SEEK_SET)) {
        *input->failure = "cannot seek HTTP upload file";
        return CURL_SEEKFUNC_FAIL;
    }
    input->offset = base + offset;
    return CURL_SEEKFUNC_OK;
}

static const char *http_upload(http_transfer *t, CURL *curl, const char *path) {
    const char *err = http_open_input(t, path);
    if (err) return err;
    if (curl_easy_setopt(curl, CURLOPT_UPLOAD, 1L) ||
        curl_easy_setopt(curl, CURLOPT_INFILESIZE_LARGE, t->inputs->size) ||
        curl_easy_setopt(curl, CURLOPT_READFUNCTION, http_file_read) ||
        curl_easy_setopt(curl, CURLOPT_READDATA, t->inputs) ||
        curl_easy_setopt(curl, CURLOPT_SEEKFUNCTION, http_file_seek) ||
        curl_easy_setopt(curl, CURLOPT_SEEKDATA, t->inputs))
        return "cannot configure HTTP file upload";
    return NULL;
}

// Vela has already parsed each description. Check the borrowed spans before
// copying into the fixed buffers required by libcurl's NUL-terminated API.
static const char *http_multipart(http_transfer *t, CURL *curl, const char *parts,
                                  size_t n, const uint64_t *spans) {
    t->mime = curl_mime_init(curl);
    if (!t->mime) return "cannot initialize HTTP multipart form";
    const char *invalid = "invalid HTTP multipart description";
    size_t start = 0;
    for (size_t i = 0; i < spans[0]; ++i) {
        const uint64_t *span = spans + 1 + 4*i;
        size_t key = span[0], media = span[1], first = span[2], end = span[3];
        char name[256], type[256];
        if (key <= start || key >= media || media >= first || first > end || end > n ||
            key - start >= sizeof name || media - key - 1 >= sizeof type) return invalid;
        memcpy(name, parts + start, key - start);
        name[key - start] = 0;
        memcpy(type, parts + key + 1, media - key - 1);
        type[media - key - 1] = 0;
        const char *data = parts + first;
        size_t length = end - first;
        start = end;
        char path[PATH_MAX];
        const char *filename = NULL;
        if (*type) {
            if (!length || length >= sizeof path) return "invalid HTTP upload path";
            memcpy(path, data, length);
            path[length] = 0;
            const char *slash = strrchr(path, '/');
            filename = slash ? slash + 1 : path;
        }
        curl_mimepart *part = curl_mime_addpart(t->mime);
        if (!part || curl_mime_name(part, name)) return "cannot create HTTP multipart field";
        if (!*type) {
            if (curl_mime_data(part, data, length)) return "cannot set HTTP multipart value";
        } else {
            const char *err = http_open_input(t, path);
            if (err) return err;
            if (curl_mime_filename(part, filename) || curl_mime_type(part, type) ||
                curl_mime_data_cb(part, t->inputs->size, http_file_read, http_file_seek,
                                  NULL, t->inputs))
                return "cannot configure HTTP multipart file";
        }
    }
    if (start != n) return invalid;
    if (curl_easy_setopt(curl, CURLOPT_MIMEPOST, t->mime))
        return "cannot configure HTTP multipart form";
    return NULL;
}

static size_t http_file_write(char *buf, size_t width, size_t count, void *ctx) {
    http_transfer *t = ctx;
    if (!width || !count) return 0;
    if (count > (HTTP_FILE_LIMIT - t->written) / width) {
        t->failure = "HTTP download exceeds 1 GiB";
        return 0;
    }
    size_t n = width * count;
    if (fwrite(buf, 1, n, t->output) != n) {
        t->failure = "cannot write HTTP download";
        return 0;
    }
    t->written += n;
    return n;
}

static const char *http_download(http_transfer *t, CURL *curl, const char *path) {
    struct stat st;
    if (!*path || (!lstat(path, &st) ? !S_ISREG(st.st_mode) : errno != ENOENT))
        return "invalid HTTP download destination";
    // Create a private file alongside the destination for an atomic rename.
    const char *slash = strrchr(path, '/');
    size_t dir = slash ? (size_t)(slash + 1 - path) : 0;
    const char suffix[] = ".vela-http-XXXXXX";
    char *tmp = malloc(dir + sizeof suffix);
    if (!tmp) return "cannot allocate HTTP download path";
    memcpy(tmp, path, dir);
    memcpy(tmp + dir, suffix, sizeof suffix);
    int fd = mkstemp(tmp);
    if (fd < 0) {
        free(tmp);
        return "cannot create temporary HTTP download";
    }
    t->temporary = tmp;
    t->destination = path;
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) < 0 || !(t->output = fdopen(fd, "wb"))) {
        close(fd);
        return "cannot open HTTP download stream";
    }
    if (curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, http_file_write) ||
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, t))
        return "cannot configure HTTP download";
    return NULL;
}

// A redirect, authentication challenge or interim response must never leave
// bytes from an earlier response in the final download.
static const char *http_transfer_reset(http_transfer *t) {
    t->expected = 0;
    if (!t->output || !t->written) return NULL;
    if (fflush(t->output) || ftruncate(fileno(t->output), 0) || fseeko(t->output, 0, SEEK_SET))
        return t->failure = "cannot restart HTTP download";
    t->written = 0;
    return NULL;
}

// Resume only an unchanged local prefix of one identity representation.
// The ETag and prefix must have been obtained together by the caller.
static const char *http_resume_source(const char *path, struct stat *original) {
    if (lstat(path, original) || !S_ISREG(original->st_mode) ||
        original->st_size <= 0 || original->st_size >= HTTP_FILE_LIMIT)
        return "expected a regular, nonempty HTTP download prefix below 1 GiB";
    return NULL;
}

static const char *http_resume_position(http_transfer *t, const struct stat *original,
                                        uint64_t expected) {
    if (!expected) return NULL;
    if (expected > HTTP_FILE_LIMIT || expected <= (uint64_t)original->st_size)
        return "invalid HTTP resume size";
    if (fseeko(t->output, original->st_size, SEEK_SET)) return "cannot position HTTP download";
    t->written = (size_t)original->st_size;
    t->expected = expected;
    return NULL;
}

static bool http_same_file(const struct stat *a, const struct stat *b) {
    if (a->st_dev != b->st_dev || a->st_ino != b->st_ino || a->st_size != b->st_size) return false;
#ifdef __APPLE__
    return a->st_ctimespec.tv_sec == b->st_ctimespec.tv_sec &&
           a->st_ctimespec.tv_nsec == b->st_ctimespec.tv_nsec;
#else
    return a->st_ctim.tv_sec == b->st_ctim.tv_sec && a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
#endif
}

// Keep the received suffix private until wait. Cancellation and unsuccessful
// attempts do not have to read or duplicate any of the original file.
static const char *http_resume_complete(http_transfer *t, const struct stat *original) {
    struct stat current;
    const char *changed = "HTTP download prefix changed";
    if (lstat(t->destination, &current) || !http_same_file(original, &current)) return changed;
    if (!t->expected) return NULL;
    if (t->written != t->expected) return "incomplete HTTP resume range";
    int fd = open(t->destination, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return "cannot open HTTP download prefix";
    const char *err = NULL;
    if (fstat(fd, &current) || !http_same_file(original, &current)) err = changed;
    if (!err && fseeko(t->output, 0, SEEK_SET)) err = "cannot position HTTP download";
    char buf[32768];
    size_t left = (size_t)original->st_size;
    while (!err && left) {
        ssize_t got = read(fd, buf, left < sizeof buf ? left : sizeof buf);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0 || fwrite(buf, 1, (size_t)got, t->output) != (size_t)got)
            err = "cannot copy HTTP download prefix";
        else left -= (size_t)got;
    }
    close(fd);
    if (lstat(t->destination, &current) || !http_same_file(original, &current)) return changed;
    return err;
}

static const char *http_transfer_finish(http_transfer *t, bool publish) {
    curl_mime_free(t->mime);
    while (t->inputs) {
        http_input *input = t->inputs;
        t->inputs = input->next;
        fclose(input->stream);
        free(input);
    }
    if (!t->output) publish = false;
    if (t->output && fclose(t->output) && !t->failure)
        t->failure = "cannot finish HTTP download";
    if (t->temporary) {
        if (publish && !t->failure) {
            if (rename(t->temporary, t->destination)) t->failure = "cannot save HTTP download";
        }
        if (!publish || t->failure) unlink(t->temporary);
        free(t->temporary);
    }
    const char *failure = t->failure;
    *t = (http_transfer){.failure = failure};
    return failure;
}
