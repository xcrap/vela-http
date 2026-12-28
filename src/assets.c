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

vx_count vx_http_asset_size(const char *key) {
    http_asset *a = hs_asset(key);
    if (!a) return (vx_count){0, vx_error("unknown HTTP asset").error};
    return (vx_count){(uint64_t)a->info.st_size, VX_EMPTY};
}

vx_result vx_http_asset_tag(const char *key) {
    http_asset *a = hs_asset(key);
    if (!a) return vx_error("unknown HTTP asset");
    const struct stat *info = &a->info;
#ifdef __APPLE__
    struct timespec modified = info->st_mtimespec, changed = info->st_ctimespec;
#else
    struct timespec modified = info->st_mtim, changed = info->st_ctim;
#endif
    char tag[160];
    int n = snprintf(tag, sizeof tag, "\"%llx-%llx-%llx-%llx-%lx-%llx-%lx\"",
        (unsigned long long)info->st_dev, (unsigned long long)info->st_ino,
        (unsigned long long)info->st_size, (unsigned long long)modified.tv_sec,
        (unsigned long)modified.tv_nsec, (unsigned long long)changed.tv_sec,
        (unsigned long)changed.tv_nsec);
    return vx_ok(tag, (size_t)n);
}

vx_result vx_http_asset_modified(const char *key) {
    http_asset *a = hs_asset(key);
    if (!a) return vx_error("unknown HTTP asset");
    struct tm tm;
    time_t stamp = a->info.st_mtime;
    if (!gmtime_r(&stamp, &tm) || tm.tm_year < -299 || tm.tm_year > 8099)
        return vx_error("asset modification time out of range");
    char date[40];
    int n = snprintf(date, sizeof date, "%.3s, %02d %.3s %04d %02d:%02d:%02d GMT",
        &"SunMonTueWedThuFriSat"[3 * tm.tm_wday], tm.tm_mday,
        &"JanFebMarAprMayJunJulAugSepOctNovDec"[3 * tm.tm_mon], 1900 + tm.tm_year,
        tm.tm_hour, tm.tm_min, tm.tm_sec);
    return vx_ok(date, (size_t)n);
}

vx_result vx_http_read_asset(const char *key, uint64_t start, uint64_t count) {
    http_asset *a = hs_asset(key);
    if (!a) return vx_error("unknown HTTP asset");
    uint64_t size = a->info.st_size;
    if (start > size || count > size - start || count > BODY_LIMIT)
        return vx_error("invalid HTTP asset range");
    if (!count) return vx_http_blob(NULL, 0);
    char *data = vx_alloc(count);
    size_t read = 0;
    while (read < count) {
        ssize_t got = pread(a->fd, data + read, count - read, (off_t)(start + read));
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) {
            vx_release(data);
            return vx_error("asset changed or read failed");
        }
        read += (size_t)got;
    }
    return (vx_result){data, VX_EMPTY};
}
