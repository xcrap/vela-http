// Optional codecs. Resolve only the supported provider names and retain the
// handle for the duration of a call. A missing provider is an ordinary result.
#include <dlfcn.h>
#if __has_include(<zlib.h>)
#include <zlib.h>
#define HTTP_HAVE_ZLIB 1
#endif

typedef struct {
    void *lib;
    size_t (*zstd)(void *, size_t, const void *, size_t, int);
    int (*brotli)(int, int, int, size_t, const uint8_t *, size_t *, uint8_t *);
#ifdef HTTP_HAVE_ZLIB
    int (*init)(z_streamp, int, int, int, int, int, const char *, int);
    int (*run)(z_streamp, int);
    int (*end)(z_streamp);
#endif
} http_codec;

static bool http_load_codec(const char *coding, http_codec *c) {
#ifdef __APPLE__
    const char *zstd = "/opt/homebrew/opt/zstd/lib/libzstd.1.dylib";
    const char *br = "/opt/homebrew/opt/brotli/lib/libbrotlienc.1.dylib";
    const char *gzip = "/usr/lib/libz.1.dylib";
#else
    const char *zstd = "libzstd.so.1", *br = "libbrotlienc.so.1", *gzip = "libz.so.1";
#endif
    const char *path = !strcmp(coding, "zstd") ? zstd :
        !strcmp(coding, "br") ? br : !strcmp(coding, "gzip") ? gzip : NULL;
    if (!path || !(c->lib = dlopen(path, RTLD_LOCAL | RTLD_NOW))) return false;
    if (path == zstd) {
        c->zstd = dlsym(c->lib, "ZSTD_compress");
        if (c->zstd) return true;
    } else if (path == br) {
        c->brotli = dlsym(c->lib, "BrotliEncoderCompress");
        if (c->brotli) return true;
#ifdef HTTP_HAVE_ZLIB
    } else {
        c->init = dlsym(c->lib, "deflateInit2_");
        c->run = dlsym(c->lib, "deflate");
        c->end = dlsym(c->lib, "deflateEnd");
        if (c->init && c->run && c->end) return true;
#endif
    }
    dlclose(c->lib);
    return false;
}

uint64_t vx_http_has_codec(const char *coding) {
    http_codec codec = {0};
    if (!http_load_codec(coding, &codec)) return 0;
    dlclose(codec.lib);
    return 1;
}

// The checked Vela caller supplies distinct borrowed buffers and the
// selected codec level. Keep ABI width checks at the provider boundary.
vx_count vx_http_compress_into(const char *coding, const uint8_t *input, size_t n,
                               uint8_t *data, size_t cap, uint64_t level) {
    if (!cap || cap > UINT_MAX || n > UINT_MAX || level > INT_MAX)
        return (vx_count){0, vx_error("invalid HTTP compression arguments").error};
    http_codec c = {0};
    if (!http_load_codec(coding, &c))
        return (vx_count){0, vx_error("HTTP codec unavailable").error};
    if (!n) input = (const uint8_t *)"";
    size_t written = 0;
    if (c.zstd) {
        // Zstd errors are negative size_t values outside the output range.
        written = c.zstd(data, cap, input, n, (int)level);
    } else if (c.brotli) {
        size_t used = cap;
        if (c.brotli((int)level, 22, 0, n, input, &used, data)) written = used;
#ifdef HTTP_HAVE_ZLIB
    } else {
        z_stream stream = {0};
        if (c.init(&stream, (int)level, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY,
                   ZLIB_VERSION, sizeof stream) == Z_OK) {
            stream.next_in = (Bytef *)input;
            stream.avail_in = (uInt)n;
            stream.next_out = data;
            stream.avail_out = (uInt)cap;
            if (c.run(&stream, Z_FINISH) == Z_STREAM_END) written = stream.total_out;
            c.end(&stream);
        }
#endif
    }
    dlclose(c.lib);
    // Zero lets the Vela caller distinguish an unsuccessful codec run
    // from an unavailable provider. A valid compressed frame is nonempty.
    return (vx_count){written <= cap ? written : 0, VX_EMPTY};
}
