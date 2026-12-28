// Service builds keep each Vela worker's resources private. Old programs
// continue to use the single-threaded transport without the Rust archive.
typedef vx_result (*ws_handler)(const char *id);
#ifdef VX_service
#define HTTP_LOCAL _Thread_local
static HTTP_LOCAL bool http_in_handler;
extern vx_result vx_transport_metrics(const char *, uint64_t *, size_t);
extern vx_result vx_transport_read(const char *, const char *, const char *);
extern vx_result vx_transport_write(const char *, const char *, uint64_t, const char *, const void *, size_t);
extern int vx_transport_upgrade(const char *, const char *, uint64_t, const char *);
extern int vx_transport_handoff(void *, ws_handler);
static void http_thread_clean(void);
#define HTTP_READ(key, op, arg) do { if ((key)[0] == '@') \
    return vx_transport_read(key, op, arg); } while (0)
#define HTTP_WRITE(key, op, status, headers, body, length) do { if ((key)[0] == '@') \
    return vx_transport_write(key, op, status, headers, body, length); } while (0)
#else
#define HTTP_LOCAL
#define HTTP_READ(key, op, arg) ((void)0)
#define HTTP_WRITE(key, op, status, headers, body, length) ((void)0)
#endif
