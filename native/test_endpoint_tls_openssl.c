// endpoint_tls.c with the real tls_client.c, tls_session.c and OpenSSL, against an
// OpenSSL server in the same process. Offline: the "TCP" socket is one end of an
// anonymous AF_UNIX socketpair, and only the connect and address calls are replaced.
// Keys and certificates are made in memory for each run, by the helpers of
// test_tls_fd.c, whose own main is not run. Certificate checks are never changed: the
// wrappers below only count and read. Run by test_endpoint_tls_openssl.py.
#define main test_tls_fd_main
#include "test_tls_fd.c"
#undef main
#include "endpoint_tls.h"
#include <arpa/inet.h>
#include <netinet/in.h>

enum { NOW = 1000, END = 2000, PORT = 8770 };
static const aa_link LINK = {7, 3};

static struct {
    int fd, sockets, connects, closes, frees;
    long verify; // OpenSSL's verdict when the bridge gave up
    struct sockaddr_in6 to;
} os;

static int fake_socket(int family, int type, int protocol) {
    CHECK(family == AF_INET6 && type == SOCK_STREAM && protocol == IPPROTO_TCP);
    ++os.sockets;
    return os.fd;
}
static int fake_connect(int fd, const struct sockaddr *to, socklen_t size) {
    CHECK(fd == os.fd && size == sizeof os.to && (mode(fd) & O_NONBLOCK));
    memcpy(&os.to, to, sizeof os.to);
    ++os.connects;
    errno = EINPROGRESS;
    return -1;
}
static int fake_getsockopt(int fd, int level, int name, void *value, socklen_t *size) {
    CHECK(fd == os.fd && level == SOL_SOCKET && name == SO_ERROR && *size == sizeof(int));
    memset(value, 0, sizeof(int));
    return 0;
}
static int fake_getpeername(int fd, struct sockaddr *peer, socklen_t *size) {
    CHECK(fd == os.fd && os.connects == 1 && *size == sizeof os.to);
    memcpy(peer, &os.to, sizeof os.to);
    return 0;
}
static int counted_close(int fd) {
    CHECK(fd == os.fd && os.frees == 1 && !os.closes);
    ++os.closes;
    return close(fd);
}
static void counted_free(SSL *ssl) {
    CHECK(ssl && !os.frees && !os.closes);
    ++os.frees;
    os.verify = SSL_get_verify_result(ssl);
    aa_tls_client_free(ssl);
}

#define socket fake_socket
#define connect fake_connect
#define getsockopt fake_getsockopt
#define getpeername fake_getpeername
#define close counted_close
#define aa_tls_client_free counted_free
#include "endpoint_connect.c"
#include "endpoint_tls.c"
#undef socket
#undef connect
#undef getsockopt
#undef getpeername
#undef close
#undef aa_tls_client_free

// The discovered host is always the name in the certificate, which must not matter.
static aa_peers table(void) {
    aa_peers t = {.count = 1};
    aa_peer *p = &t.peer[0];
    memcpy(p->instance, "\x01" "a", 2);
    memcpy(p->host, "\x08" "receiver" "\x04" "test", 15);
    p->port = PORT;
    p->has_ipv6 = 1;
    p->ipv6[0] = 0xfe; p->ipv6[1] = 0x80; p->ipv6[15] = 1;
    return t;
}

// One whole attempt. Returns its final status, after one more step of the server.
static int attempt(aa_endpoint_tls *t, SSL *server, sockets s, const char *trusted,
                   const char *pem, aa_endpoint_tls_connection *out, int *server_done,
                   int *server_reason) {
    aa_peers peers = table();
    aa_endpoint e;
    memset(&os, 0, sizeof os);
    os.fd = s.near;
    os.verify = -1;
    CHECK(!aa_endpoint_select(&e, &peers, 0, LINK, NOW, END));
    CHECK(aa_endpoint_tls_start(t, &e, &peers, LINK, NOW, trusted, pem, strlen(pem)) ==
          AA_ENDPOINT_TLS_WANT_WRITE);
    CHECK(t->fd == s.near && os.sockets == 1 && os.connects == 1);
    CHECK(os.to.sin6_family == AF_INET6 && os.to.sin6_port == htons(PORT));
    CHECK(os.to.sin6_scope_id == LINK.scope_id);
    CHECK(!memcmp(&os.to.sin6_addr, peers.peer[0].ipv6, 16));
    // Connected, real SSL made, nothing sent.
    CHECK(aa_endpoint_tls_step(t, &peers, LINK, NOW, 1, out) == AA_ENDPOINT_TLS_WANT_WRITE);
    CHECK(t->ssl && !out->ssl && out->fd == -1 && silent(s.far));

    double deadline = now() + 10;
    int waited = 0;
    for (;;) {
        CHECK(now() < deadline);
        struct pollfd p = {t->fd, t->status == AA_ENDPOINT_TLS_WANT_READ ? POLLIN : POLLOUT, 0};
        int ready = poll(&p, 1, 100);
        CHECK(ready >= 0);
        int status = aa_endpoint_tls_step(t, &peers, LINK, NOW + 1, ready, out);
        CHECK(status == t->status);
        waited |= status == AA_ENDPOINT_TLS_WANT_READ;
        ERR_clear_error();
        *server_done = SSL_do_handshake(server) == 1;
        *server_reason = ERR_GET_REASON(ERR_peek_error());
        ERR_clear_error();
        if (status == AA_ENDPOINT_TLS_WANT_READ || status == AA_ENDPOINT_TLS_WANT_WRITE) {
            CHECK(!out->ssl && out->fd == -1);
            continue;
        }
        CHECK(waited);
        return status;
    }
}

static void trusted(int version) {
    sockets s = open_pair();
    nonblocking(s.far);
    SSL *server = serve(s.far, version);
    aa_endpoint_tls t = {0};
    aa_endpoint_tls_connection c;
    int done, reason;
    CHECK(attempt(&t, server, s, PEER, ca_pem, &c, &done, &reason) == AA_ENDPOINT_TLS_READY);
    CHECK(done && c.ssl && c.fd == s.near);
    CHECK(!t.ssl && t.fd == -1 && !os.frees && !os.closes);
    aa_endpoint_tls_cancel(&t); // must not touch what was given away
    CHECK(!os.frees && !os.closes);

    aa_session session;
    CHECK(!aa_tls_session(c.ssl, "other.test", HOST, &session) && !session.id);
    CHECK(aa_tls_session(c.ssl, PEER, HOST, &session));
    CHECK(session.id && session.auth == AA_AUTH_CHAIN);
    CHECK(session.tls_version == (uint32_t)version && !strcmp(session.host, HOST));
    const char *sni = SSL_get_servername(server, TLSEXT_NAMETYPE_host_name);
    CHECK(sni && !strcmp(sni, PEER));

    char got[4];
    CHECK(SSL_write(c.ssl, "ping", 4) == 4 && SSL_read(server, got, 4) == 4);
    CHECK(!memcmp(got, "ping", 4));
    CHECK(SSL_write(server, "pong", 4) == 4 && SSL_read(c.ssl, got, 4) == 4);
    CHECK(!memcmp(got, "pong", 4));

    aa_tls_client_free(c.ssl);
    SSL_free(server);
    still_open(s, mode(s.near));
    close_pair(s);
    puts("accepted: trusted peer, handoff, session, data");
}

static void refused(const char *what, int version, const char *peer, const char *pem,
                    long verify, int alert) {
    sockets s = open_pair();
    nonblocking(s.far);
    SSL *server = serve(s.far, version);
    aa_endpoint_tls t = {0};
    aa_endpoint_tls_connection c;
    int done, reason;
    CHECK(attempt(&t, server, s, peer, pem, &c, &done, &reason) == AA_ENDPOINT_TLS_FAILED);
    CHECK(!c.ssl && c.fd == -1 && !t.ssl && t.fd == -1);
    CHECK(os.frees == 1 && os.closes == 1 && os.verify == verify);
    CHECK(!done && reason == alert); // the server was told why, and never finished
    aa_session session;
    CHECK(!aa_tls_session(c.ssl, peer, HOST, &session) && !session.id);
    char byte;
    CHECK(recv(s.far, &byte, 1, MSG_DONTWAIT) == 0); // really closed, nothing more sent
    SSL_free(server);
    CHECK(!close(s.far));
    printf("refused: %s\n", what);
}

int main(void) {
    CHECK(signal(SIGPIPE, SIG_IGN) != SIG_ERR);
    CHECK(OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, NULL)); // no openssl.cnf
    puts(OpenSSL_version(OPENSSL_VERSION));
    ca = make(NULL, "AirAlpha test CA");
    other_ca = make(NULL, "Unrelated test CA");
    leaf = make(&ca, "receiver");
    ca_pem = text(ca.cert);
    other_pem = text(other_ca.cert);
    for (int v = TLS1_2_VERSION; v <= TLS1_3_VERSION; ++v) {
        puts(v == TLS1_3_VERSION ? "TLS 1.3" : "TLS 1.2");
        trusted(v);
        refused("wrong name, although discovery advertised the certificate's", v, "other.test",
                ca_pem, X509_V_ERR_HOSTNAME_MISMATCH, SSL_R_SSLV3_ALERT_BAD_CERTIFICATE);
        refused("wrong anchor", v, PEER, other_pem,
                X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY, SSL_R_TLSV1_ALERT_UNKNOWN_CA);
    }
    drop(ca); drop(other_ca); drop(leaf);
    free(ca_pem); free(other_pem);
    puts("PASS");
    return 0;
}
