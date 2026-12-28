vx_result vx_http_body_bytes(const char *key) {
    HTTP_READ(key, "bodyBytes", "");
    hs_peer *p = hs_find_request(key);
    if (!p) return vx_error(hs_expired);
    if (p->server->streaming) return vx_error("use http.bodyChunk on a streaming listener");
    return vx_http_blob(p->msg.body, p->msg.used);
}

// After dispatch, the application drives one bounded read at a time.
// Preserve pipelined bytes and keep the original deadline across chunks.
vx_result vx_http_body_chunk(const char *key) {
    HTTP_READ(key, "bodyChunk", "");
    hs_peer *p = hs_find_request(key);
    if (!p) return vx_error(hs_expired);
    hs_message *m = &p->msg;
    if (!p->server->streaming) return vx_error("enable http.streaming before accepting requests");
    while (m->state != HS_READY) {
        if (now_ms() >= p->deadline) {
            hs_reject(p, 408);
            return vx_error("request body timed out");
        }
        if (p->first == p->last) {
            ssize_t n = recv(p->fd, p->input, sizeof p->input, 0);
            if (n < 0 && errno == EINTR) continue;
            if (n < 0 && errno == EAGAIN) {
                if (ready(p->fd, POLLIN, p->deadline)) continue;
                hs_reject(p, 408);
                return vx_error("request body timed out");
            }
            if (n <= 0) {
                hs_drop(p);
                return vx_error("incomplete HTTP body");
            }
            p->first = 0;
            p->last = (size_t)n;
        }
        if (m->state == HS_LENGTH || m->state == HS_DATA) {
            size_t n = p->last - p->first;
            if (n > m->remaining) n = m->remaining;
            vx_result bytes = vx_http_blob(p->input + p->first, n);
            p->first += n;
            m->received += n;
            m->remaining -= n;
            if (!m->remaining) m->state = m->state == HS_LENGTH ? HS_READY : HS_CRLF;
            return bytes;
        }
        int error = hs_consume(p);
        if (error) {
            hs_reject(p, error);
            return vx_error(error == 413 ? "HTTP body limit exceeded" : "invalid chunk framing or trailers");
        }
    }
    return vx_http_blob(NULL, 0);
}
