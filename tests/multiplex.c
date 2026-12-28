// Some curl CLIs lack --parallel-max-host even though their libcurl
// supports the cap. Use the same TLS, protocol and reporting requirements.
#include <curl/curl.h>
#include <stdio.h>
#include <string.h>

#if LIBCURL_VERSION_NUM < 0x080200
int main(void) {
    return 77; // CURLINFO_CONN_ID is unavailable before libcurl 8.2.
}
#else
#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "multiplex client failed at line %d: %s\n", __LINE__, #condition); \
    goto done; \
} } while (0)

// libcurl 8.14 can discard an easy handle's last connection ID once the
// peer drains the server. Record it while receiving this stream's body.
struct stream {
    CURL *easy;
    FILE *body;
    curl_off_t id;
};

static size_t receive(char *bytes, size_t width, size_t count, void *arg) {
    struct stream *stream = arg;
    curl_off_t id;
    if (curl_easy_getinfo(stream->easy, CURLINFO_CONN_ID, &id) || id < 0) return 0;
    if (stream->id >= 0 && stream->id != id) return 0;
    stream->id = id;
    return fwrite(bytes, 1, width * count, stream->body);
}

int main(int argc, char **argv) {
    if (argc != 4 || curl_global_init(CURL_GLOBAL_DEFAULT)) return 1;
    const char *names[] = {"first", "second"};
    long protocol = !strcmp(argv[1], "2") ? CURL_HTTP_VERSION_2TLS : CURL_HTTP_VERSION_3ONLY;
    CURLM *multi = curl_multi_init();
    CURL *easy[2] = {0};
    struct stream streams[2] = {0};
    int result = 1;
    CHECK(multi);
    CHECK(!curl_multi_setopt(multi, CURLMOPT_MAX_HOST_CONNECTIONS, 1L));
    CHECK(!curl_multi_setopt(multi, CURLMOPT_PIPELINING, CURLPIPE_MULTIPLEX));
    for (int i = 0; i < 2; i++) {
        char url[128];
        int n = snprintf(url, sizeof url, "%s/%s", argv[2], names[i]);
        CHECK(n > 0 && (size_t)n < sizeof url);
        easy[i] = curl_easy_init();
        streams[i] = (struct stream){easy[i], fopen(names[i], "wb"), -1};
        CHECK(streams[i].body && easy[i]);
        CHECK(!curl_easy_setopt(easy[i], CURLOPT_URL, url));
        CHECK(!curl_easy_setopt(easy[i], CURLOPT_PROXY, ""));
        CHECK(!curl_easy_setopt(easy[i], CURLOPT_CAINFO, argv[3]));
        CHECK(!curl_easy_setopt(easy[i], CURLOPT_HTTP_VERSION, protocol));
        CHECK(!curl_easy_setopt(easy[i], CURLOPT_PIPEWAIT, 1L));
        CHECK(!curl_easy_setopt(easy[i], CURLOPT_TIMEOUT, 8L));
        CHECK(!curl_easy_setopt(easy[i], CURLOPT_WRITEFUNCTION, receive));
        CHECK(!curl_easy_setopt(easy[i], CURLOPT_WRITEDATA, &streams[i]));
        CHECK(!curl_multi_add_handle(multi, easy[i]));
    }
    int running;
    do {
        CHECK(!curl_multi_perform(multi, &running));
        if (running) CHECK(!curl_multi_poll(multi, NULL, 0, 1000, NULL));
    } while (running);
    long total = 0;
    for (int i = 0; i < 2; i++) {
        int left;
        CURLMsg *msg = curl_multi_info_read(multi, &left);
        CHECK(msg && msg->msg == CURLMSG_DONE && msg->data.result == CURLE_OK);
        const struct stream *stream = &streams[msg->easy_handle == easy[1]];
        CHECK(stream->easy == msg->easy_handle && stream->id >= 0);
        long version, status, connects;
        CHECK(!curl_easy_getinfo(msg->easy_handle, CURLINFO_NUM_CONNECTS, &connects));
        total += connects;
        CHECK(!curl_easy_getinfo(msg->easy_handle, CURLINFO_HTTP_VERSION, &version));
        CHECK(!curl_easy_getinfo(msg->easy_handle, CURLINFO_RESPONSE_CODE, &status));
        const int major = version == CURL_HTTP_VERSION_2_0 ? 2 : version == CURL_HTTP_VERSION_3 ? 3 : 1;
        printf("%" CURL_FORMAT_CURL_OFF_T " %d %ld\n", stream->id, major, status);
    }
    CHECK(total == 1);
    result = 0;
done:
    for (int i = 0; i < 2; i++) {
        if (easy[i]) {
            curl_multi_remove_handle(multi, easy[i]);
            curl_easy_cleanup(easy[i]);
        }
        if (streams[i].body) fclose(streams[i].body);
    }
    if (multi) curl_multi_cleanup(multi);
    curl_global_cleanup();
    return result;
}
#endif
