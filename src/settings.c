// Configure a direct listener before its first poll. Existing programs keep
// their original budgets. The transport owns its own settings and counters.
vx_result vx_http_configure(const char *id, const char *key, const char *value) {
    if (vx_len(key) > 40) return vx_error("unknown HTTP setting");
#ifdef VX_service
    if (*id == '@') {
        char operation[48];
        snprintf(operation, sizeof operation, "set-%s", key);
        return vx_transport_read(id, operation, value);
    }
#endif
    hs_server *s = hs_find_server(id);
    if (!s) return vx_error(hs_closed);
    if (s->started) return vx_error("configure HTTP before accepting requests");
    uint64_t n = http_id(value);
    if (!strcmp(key, "streaming")) {
        if (n != 1 && strcmp(value, "0")) return vx_error("streaming expects 0 or 1");
        if (!n && s->max_body > BODY_LIMIT) return vx_error("reduce the body limit before buffering");
        s->streaming = n != 0;
    } else if (!strcmp(key, "maxBody")) {
        if (!n || n > (s->streaming ? 1ULL << 40 : BODY_LIMIT))
            return vx_error("expected 1..16 MiB buffered or up to 1 TiB streamed");
        s->max_body = n;
    } else if (!strcmp(key, "maxHeaders")) {
        if (n < 512 || n > HC_HEADER_LIMIT) return vx_error("expected 512..65536 header bytes");
        s->max_headers = n;
    } else if (!strcmp(key, "maxConnections")) {
        if (!n || n > HS_PEERS) return vx_error("expected 1..1024 HTTP connections");
        if (listen(s->fd, (int)n)) return vx_error("cannot set HTTP listen backlog");
        s->max_peers = (int)n;
    } else {
        if (!n || n > INT_MAX) return vx_error("unsupported HTTP setting or invalid timeout");
        if (!strcmp(key, "readTimeout")) s->read_ms = n;
        else if (!strcmp(key, "writeTimeout")) s->write_ms = n;
        else if (!strcmp(key, "idleTimeout")) s->idle_ms = n;
        else return vx_error("unsupported direct HTTP setting");
    }
    return vx_ok("", 0);
}

vx_result vx_http_peer(const char *key) {
    HTTP_READ(key, "peer", "");
    hs_peer *p = hs_find_request(key);
    return p ? vx_ok(p->address, strlen(p->address)) : vx_error(hs_expired);
}

vx_result vx_http_trace(const char *key) {
    HTTP_READ(key, "trace", "");
    hs_peer *p = hs_find_request(key);
    return p ? http_number(p->msg.id) : vx_error(hs_expired);
}

vx_result vx_http_metrics(const char *key) {
    HTTP_READ(key, "metrics", "");
    hs_server *s = hs_find_server(key);
    if (!s) {
        hs_peer *p = hs_find_request(key);
        if (!p) return vx_error(hs_expired);
        s = p->server;
    }
    int connections = 0, active = 0;
    for (int i = 0; i < s->max_peers; ++i) {
        if (!s->peers[i]) continue;
        connections++;
        active += s->peers[i]->msg.id != 0;
    }
    char json[320];
    int n = snprintf(json, sizeof json,
        "{\"connections\":%d,\"accepted\":%llu,\"requests\":%llu,\"active\":%d,"
        "\"rejected\":%llu,\"timeouts\":%llu,\"errors\":%llu}",
        connections, (unsigned long long)s->accepted, (unsigned long long)s->requests,
        active, (unsigned long long)s->rejected, (unsigned long long)s->timeouts,
        (unsigned long long)s->errors);
    return vx_ok(json, (size_t)n);
}

vx_result vx_http_client_certificate(const char *key) {
    HTTP_READ(key, "clientCertificate", "");
    if (!hs_find_request(key)) return vx_error(hs_expired);
    return vx_http_blob(NULL, 0);
}
