#define _POSIX_C_SOURCE 200809L
#include "nort_crypto.h"
#include "nort_framing.h"
#include "nort_nostr.h"
#include "nort_tunnel.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define CHECK(cond) \
    do { \
        if (!(cond)) { \
            fprintf(stderr, "ASSERTION FAILED at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            exit(1); \
        } \
    } while (0)

static void test_chacha20_rfc8439(void) {
    uint8_t key[32], nonce[12], expected[114];
    CHECK(nort_hex_decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", key, 32) == 0);
    CHECK(nort_hex_decode("000000000000004a00000000", nonce, 12) == 0);
    CHECK(nort_hex_decode(
        "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"
        "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8"
        "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
        "5af90bbf74a35be6b40b8eedf2785e42874d", expected, sizeof(expected)) == 0);

    const char *pt = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    uint8_t out[114];
    nort_chacha20_transform(key, nonce, 1u, (const uint8_t *)pt, out, sizeof(expected));
    CHECK(memcmp(out, expected, sizeof(expected)) == 0);
}

static void test_nip44_padding_and_roundtrip(void) {
    CHECK(nort_nip44_calc_padded_len(1) == 32);
    CHECK(nort_nip44_calc_padded_len(32) == 32);
    CHECK(nort_nip44_calc_padded_len(33) == 64);
    CHECK(nort_nip44_calc_padded_len(256) == 256);
    CHECK(nort_nip44_calc_padded_len(257) == 320);
    CHECK(nort_nip44_calc_padded_len(513) == 640);
    CHECK(nort_nip44_calc_padded_len(10000) == 10240);
    CHECK(nort_nip44_calc_padded_len(65535) == 65536);

    uint8_t skA[32], pkA[32], skB[32], pkB[32], skC[32], pkC[32];
    CHECK(nort_secp256k1_gen_keypair(skA, pkA) == 0);
    CHECK(nort_secp256k1_gen_keypair(skB, pkB) == 0);
    CHECK(nort_secp256k1_gen_keypair(skC, pkC) == 0);

    uint8_t convAB[32], convBA[32], convCA[32];
    CHECK(nort_nip44_conversation_key(skA, pkB, convAB) == 0);
    CHECK(nort_nip44_conversation_key(skB, pkA, convBA) == 0);
    CHECK(memcmp(convAB, convBA, 32) == 0);

    const char *msg = "{\"type\":\"tunnel_open\",\"session_id\":\"abc123\"}";
    char *enc = NULL;
    CHECK(nort_nip44_encrypt(msg, strlen(msg), convAB, &enc) == 0);

    char *dec = NULL;
    size_t dec_len = 0;
    CHECK(nort_nip44_decrypt(enc, convBA, &dec, &dec_len) == 0);
    CHECK(dec_len == strlen(msg) && strcmp(dec, msg) == 0);

    CHECK(nort_nip44_conversation_key(skC, pkA, convCA) == 0);
    char *bad_dec = NULL;
    CHECK(nort_nip44_decrypt(enc, convCA, &bad_dec, NULL) != 0);

    /* Tamper base64 payload */
    size_t elen = strlen(enc);
    enc[elen - 2] = (enc[elen - 2] == 'A') ? 'B' : 'A';
    CHECK(nort_nip44_decrypt(enc, convBA, &bad_dec, NULL) != 0);

    free(enc);
    free(dec);
}

static void test_bech32_and_schnorr(void) {
    uint8_t sk[32], pk[32], dec_pk[32], dec_sk[32];
    CHECK(nort_secp256k1_gen_keypair(sk, pk) == 0);

    char npub[96], nsec[96];
    CHECK(nort_bech32_encode_npub(pk, npub, sizeof(npub)) == 0);
    CHECK(nort_bech32_encode_nsec(sk, nsec, sizeof(nsec)) == 0);
    CHECK(nort_bech32_decode_npub(npub, dec_pk) == 0);
    CHECK(nort_bech32_decode_nsec(nsec, dec_sk) == 0);
    CHECK(memcmp(pk, dec_pk, 32) == 0);
    CHECK(memcmp(sk, dec_sk, 32) == 0);

    npub[strlen(npub) - 1] = (npub[strlen(npub) - 1] == 'q') ? 'p' : 'q';
    CHECK(nort_bech32_decode_npub(npub, dec_pk) != 0);

    char *evt_json = NULL;
    CHECK(nort_nostr_sign_event(sk, 24135, "[[\"p\",\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"]]", "hello+nostr/==", 1764090000, &evt_json) == 0);

    nort_nostr_event_t evt;
    CHECK(nort_nostr_verify_event(evt_json, &evt) == 0);
    nort_nostr_event_free(&evt);
    free(evt_json);
}

static void test_tunnel_crypto_and_framing(void) {
    uint8_t c_id[32], r_id[32], c_eph_s[32], c_eph_p[32], r_eph_s[32], r_eph_p[32];
    CHECK(nort_random_bytes(c_id, 32) == 0);
    CHECK(nort_random_bytes(r_id, 32) == 0);
    CHECK(nort_secp256k1_gen_keypair(c_eph_s, c_eph_p) == 0);
    CHECK(nort_secp256k1_gen_keypair(r_eph_s, r_eph_p) == 0);

    const char *sid = "0123456789abcdef0123456789abcdef";
    nort_tunnel_crypto_t client, router;
    CHECK(nort_tunnel_crypto_init(&client, false, c_eph_s, r_eph_p, c_id, r_id, sid, c_eph_p, r_eph_p) == 0);
    CHECK(nort_tunnel_crypto_init(&router, true, r_eph_s, c_eph_p, c_id, r_id, sid, c_eph_p, r_eph_p) == 0);

    uint8_t *env1 = NULL, *plain1 = NULL;
    size_t env1_len = 0, plain1_len = 0;
    CHECK(nort_tunnel_crypto_seal(&client, (const uint8_t *)"hello-openwrt", 13, &env1, &env1_len) == 0);
    CHECK(nort_tunnel_crypto_open(&router, env1, env1_len, &plain1, &plain1_len) == 0);
    CHECK(plain1_len == 13 && memcmp(plain1, "hello-openwrt", 13) == 0);

    /* Replay must fail */
    uint8_t *replay = NULL;
    CHECK(nort_tunnel_crypto_open(&router, env1, env1_len, &replay, &plain1_len) != 0);

    /* Reverse direction + tamper rejection */
    uint8_t *renv = NULL, *rplain = NULL;
    size_t renv_len = 0, rplain_len = 0;
    CHECK(nort_tunnel_crypto_seal(&router, (const uint8_t *)"ok", 2, &renv, &renv_len) == 0);
    renv[renv_len - 1] ^= 0x01;
    CHECK(nort_tunnel_crypto_open(&client, renv, renv_len, &rplain, &rplain_len) != 0);

    free(env1);
    free(plain1);
    free(renv);

    uint8_t *fbuf = NULL;
    size_t flen = 0;
    CHECK(nort_frame_encode(NORT_FRAME_HTTP_REQ_META, 42u, (const uint8_t *)"{}", 2, &fbuf, &flen) == 0);
    nort_frame_t df;
    CHECK(nort_frame_decode(fbuf, flen, &df) == 0);
    CHECK(df.type == NORT_FRAME_HTTP_REQ_META && df.stream_id == 42u && df.payload_len == 2);
    nort_frame_free(&df);
    free(fbuf);

    nort_tunnel_crypto_free(&client);
    nort_tunnel_crypto_free(&router);
}

typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    bool done;
} test_done_state_t;

static void on_test_tunnel_done(void *user_data) {
    test_done_state_t *st = (test_done_state_t *)user_data;
    pthread_mutex_lock(&st->mu);
    st->done = true;
    pthread_cond_broadcast(&st->cv);
    pthread_mutex_unlock(&st->mu);
}

static int test_send_all(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = send(fd, buf + off, len - off, 0);
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

static int test_recv_exact(int fd, uint8_t *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        ssize_t n = recv(fd, buf + got, len - got, 0);
        if (n <= 0) return -1;
        got += (size_t)n;
    }
    return 0;
}

static void test_tunnel_session_ping_pong(void) {
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(srv >= 0);

    int opt = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    CHECK(bind(srv, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    CHECK(listen(srv, 1) == 0);

    socklen_t alen = sizeof(addr);
    CHECK(getsockname(srv, (struct sockaddr *)&addr, &alen) == 0);
    uint16_t port = ntohs(addr.sin_port);

    uint8_t c_id[32], r_id[32], c_eph_s[32], c_eph_p[32], r_eph_s[32], r_eph_p[32];
    CHECK(nort_random_bytes(c_id, 32) == 0);
    CHECK(nort_random_bytes(r_id, 32) == 0);
    CHECK(nort_secp256k1_gen_keypair(c_eph_s, c_eph_p) == 0);
    CHECK(nort_secp256k1_gen_keypair(r_eph_s, r_eph_p) == 0);

    const char *sid = "0123456789abcdef0123456789abcdef";
    nort_tunnel_crypto_t client_tc;
    nort_tunnel_crypto_t *router_tc = calloc(1, sizeof(*router_tc));
    CHECK(router_tc != NULL);
    CHECK(nort_tunnel_crypto_init(&client_tc, false, c_eph_s, r_eph_p, c_id, r_id, sid, c_eph_p, r_eph_p) == 0);
    CHECK(nort_tunnel_crypto_init(router_tc, true, r_eph_s, c_eph_p, c_id, r_id, sid, c_eph_p, r_eph_p) == 0);

    volatile bool running = true;
    test_done_state_t done_state;
    pthread_mutex_init(&done_state.mu, NULL);
    pthread_cond_init(&done_state.cv, NULL);
    done_state.done = false;

    char url[128];
    snprintf(url, sizeof(url), "ws://127.0.0.1:%u/tunnel/%s?role=router&token=abcd", (unsigned)port, sid);
    CHECK(nort_tunnel_start_session(url, router_tc, "http://127.0.0.1:1", false, &running, on_test_tunnel_done, &done_state) == 0);

    struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
    setsockopt(srv, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    int cli = accept(srv, NULL, NULL);
    CHECK(cli >= 0);
    setsockopt(cli, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    char req_buf[2048];
    size_t req_len = 0;
    while (req_len + 1 < sizeof(req_buf)) {
        ssize_t n = recv(cli, req_buf + req_len, 1, 0);
        CHECK(n == 1);
        req_len++;
        req_buf[req_len] = '\0';
        if (req_len >= 4 && memcmp(req_buf + req_len - 4, "\r\n\r\n", 4) == 0) break;
    }
    CHECK(strstr(req_buf, "Upgrade: websocket") != NULL);

    static const char sw_resp[] =
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n\r\n";
    CHECK(test_send_all(cli, (const uint8_t *)sw_resp, sizeof(sw_resp) - 1) == 0);

    const uint8_t ping_payload[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    uint8_t *raw_ping = NULL, *enc_ping = NULL;
    size_t raw_ping_len = 0, enc_ping_len = 0;
    CHECK(nort_frame_encode(NORT_FRAME_PING, 0, ping_payload, sizeof(ping_payload), &raw_ping, &raw_ping_len) == 0);
    CHECK(nort_tunnel_crypto_seal(&client_tc, raw_ping, raw_ping_len, &enc_ping, &enc_ping_len) == 0);
    free(raw_ping);
    CHECK(enc_ping_len <= 125);

    uint8_t ws_hdr[2] = { 0x82, (uint8_t)enc_ping_len };
    CHECK(test_send_all(cli, ws_hdr, 2) == 0);
    CHECK(test_send_all(cli, enc_ping, enc_ping_len) == 0);
    free(enc_ping);

    uint8_t r_hdr[2];
    CHECK(test_recv_exact(cli, r_hdr, 2) == 0);
    CHECK((r_hdr[0] & 0x0fu) == 0x02u);
    CHECK((r_hdr[1] & 0x80u) != 0);
    size_t r_len = (size_t)(r_hdr[1] & 0x7fu);
    CHECK(r_len > 0 && r_len < 126);

    uint8_t mask[4];
    CHECK(test_recv_exact(cli, mask, 4) == 0);
    uint8_t *r_payload = malloc(r_len);
    CHECK(r_payload != NULL);
    CHECK(test_recv_exact(cli, r_payload, r_len) == 0);
    for (size_t i = 0; i < r_len; i++) r_payload[i] ^= mask[i & 3];

    uint8_t *plain_pong = NULL;
    size_t plain_pong_len = 0;
    CHECK(nort_tunnel_crypto_open(&client_tc, r_payload, r_len, &plain_pong, &plain_pong_len) == 0);
    free(r_payload);

    nort_frame_t df;
    CHECK(nort_frame_decode(plain_pong, plain_pong_len, &df) == 0);
    free(plain_pong);
    CHECK(df.type == NORT_FRAME_PONG);
    CHECK(df.stream_id == 0);
    CHECK(df.payload_len == sizeof(ping_payload));
    CHECK(memcmp(df.payload, ping_payload, sizeof(ping_payload)) == 0);
    nort_frame_free(&df);

    const uint8_t ws_close[2] = { 0x88, 0x00 };
    (void)test_send_all(cli, ws_close, sizeof(ws_close));
    running = false;
    close(cli);
    close(srv);

    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += 5;
    pthread_mutex_lock(&done_state.mu);
    while (!done_state.done) {
        if (pthread_cond_timedwait(&done_state.cv, &done_state.mu, &ts) != 0) break;
    }
    bool completed = done_state.done;
    pthread_mutex_unlock(&done_state.mu);
    CHECK(completed);

    pthread_cond_destroy(&done_state.cv);
    pthread_mutex_destroy(&done_state.mu);
    nort_tunnel_crypto_free(&client_tc);
}

int main(void) {
    CHECK(nort_crypto_init() == 0);
    test_chacha20_rfc8439();
    test_nip44_padding_and_roundtrip();
    test_bech32_and_schnorr();
    test_tunnel_crypto_and_framing();
    test_tunnel_session_ping_pong();
    nort_crypto_cleanup();
    printf("All C11 NORT-1 crypto & framing tests PASSED.\n");
    return 0;
}
