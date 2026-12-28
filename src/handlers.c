#ifdef VX_service
// The protocol driver only shares wire bytes with the Vela worker. The
// non-atomic reference count of a Vela string never crosses threads.
void vx_http_enter_handler(void) {
    http_in_handler = true;
}

static void http_thread_clean(void) {
    // Drop even those resources whose normal release was skipped by '?'.
    hc_cleanup();
    for (size_t i = 0; i < ASSET_SLOTS; ++i) {
        if (hs_assets[i].id) close(hs_assets[i].fd);
        hs_assets[i].id = 0;
    }
    for (size_t i = 0; i < HS_SERVERS; ++i) {
        hs_server *s = &hs_servers[i];
        if (!s->id) continue;
        close(s->fd);
        for (size_t j = 0; j < HS_PEERS; ++j)
            if (s->peers[j]) hs_drop(s->peers[j]);
        s->id = 0;
    }
}

void vx_http_leave_handler(void) {
    http_thread_clean();
    for (size_t i = 0; i < WS_SLOTS; ++i)
        if (ws_sockets[i].id) ws_drop(&ws_sockets[i]);
    http_in_handler = false;
}

// Reuse the same handshake validation and platform digest as HTTP/1.
int vx_http_upgrade_key(const char *upgrade, const char *connection, const char *version,
                        const char *key, char output[29]) {
    if (!ws_accept_request(upgrade, connection, version, key)) return 0;
    char *value = ws_accept_key(key);
    if (!value) return 0;
    memcpy(output, value, 29);
    free(value);
    return 1;
}
#endif
