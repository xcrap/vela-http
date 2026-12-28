// An open descriptor pins the representation between metadata and range
// reads. Only the Vela caller chooses the file. No request path resolution.
#include <sys/stat.h>
enum { ASSET_SLOTS = 16 };
typedef struct {
    uint64_t id;
    int fd;
    struct stat info;
} http_asset;
static HTTP_LOCAL http_asset hs_assets[ASSET_SLOTS];

static http_asset *hs_asset(const char *id) {
    uint64_t key = http_id(id);
    if (key) for (size_t i = 0; i < ASSET_SLOTS; ++i)
        if (hs_assets[i].id == key) return &hs_assets[i];
    return NULL;
}

vx_result vx_http_open_asset(const char *path) {
    for (size_t i = 0; i < ASSET_SLOTS; ++i) {
        http_asset *a = &hs_assets[i];
        if (a->id) continue;
        int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0) return vx_error(errno == ENOENT || errno == ELOOP || errno == ENOTDIR
            ? "asset not found" : "cannot open HTTP asset");
        if (fstat(fd, &a->info) || !S_ISREG(a->info.st_mode) || a->info.st_size < 0) {
            close(fd);
            return vx_error("asset not found");
        }
        a->fd = fd;
        a->id = http_new_id();
        return http_number(a->id);
    }
    return vx_error("too many HTTP assets");
}

vx_result vx_http_close_asset(const char *key) {
    http_asset *a = hs_asset(key);
    if (!a) return vx_error("unknown HTTP asset");
    a->id = 0;
    return close(a->fd) ? vx_error("HTTP asset close failed") : vx_ok("", 0);
}

// Supply the seven raw fstat fields in validator order. The Vela caller
// handles formatting and the HTTP calendar, including pre-epoch timestamps.
vx_result vx_http_asset_info(const char *key, uint64_t *out, size_t count) {
    http_asset *a = hs_asset(key);
    if (!a) return vx_error("unknown HTTP asset");
    const struct stat *info = &a->info;
#ifdef __APPLE__
    struct timespec modified = info->st_mtimespec, changed = info->st_ctimespec;
#else
    struct timespec modified = info->st_mtim, changed = info->st_ctim;
#endif
    const uint64_t fields[] = {
        info->st_dev, info->st_ino, info->st_size, modified.tv_sec,
        modified.tv_nsec, changed.tv_sec, changed.tv_nsec
    };
    if (count != sizeof fields / sizeof fields[0]) return vx_error("invalid HTTP asset fields");
    memcpy(out, fields, sizeof fields);
    return vx_ok("", 0);
}

// File offsets are relative to the pinned descriptor. Never return an early
// EOF as a successful read if the representation has been truncated.
static bool http_asset_read(http_asset *a, uint64_t start, uint8_t *data, size_t count) {
    size_t read = 0;
    while (read < count) {
        ssize_t got = pread(a->fd, data + read, count - read, (off_t)(start + read));
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) return false;
        read += (size_t)got;
    }
    return true;
}

vx_count vx_http_read_asset_into(const char *key, uint64_t start, uint8_t *data, size_t capacity) {
    http_asset *a = hs_asset(key);
    if (!a) return (vx_count){0, vx_error("unknown HTTP asset").error};
    uint64_t size = a->info.st_size;
    if (start > size || !capacity || capacity > BODY_LIMIT)
        return (vx_count){0, vx_error("invalid HTTP asset range").error};
    size_t count = size - start < capacity ? size - start : capacity;
    if (!http_asset_read(a, start, data, count))
        return (vx_count){0, vx_error("asset changed or read failed").error};
    return (vx_count){count, VX_EMPTY};
}

vx_result vx_http_read_asset(const char *key, uint64_t start, uint64_t count) {
    http_asset *a = hs_asset(key);
    if (!a) return vx_error("unknown HTTP asset");
    uint64_t size = a->info.st_size;
    if (start > size || count > size - start || count > BODY_LIMIT)
        return vx_error("invalid HTTP asset range");
    if (!count) return vx_http_blob(NULL, 0);
    char *data = vx_alloc(count);
    if (!http_asset_read(a, start, (uint8_t *)data, count)) {
        vx_release(data);
        return vx_error("asset changed or read failed");
    }
    return (vx_result){data, VX_EMPTY};
}
