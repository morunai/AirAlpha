// The public aa_tls_client_* functions and aa_tls_session over a real descriptor,
// against an OpenSSL server in the same process. Each connection is an anonymous
// AF_UNIX socketpair: no address, listener, file or network. Keys and certificates
// are made in memory for each run. tls_client.c is linked, not included.
// Run by test_tls_fd.py.
#include "tls_client.h"
#include <errno.h>
#include <fcntl.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, #x); ERR_print_errors_fp(stderr); exit(1); } } while (0)
#define PEER "receiver.test"
#define HOST "[fe80::1]:8770"

typedef struct { X509 *cert; EVP_PKEY *key; } identity;
typedef struct { int near, far; } sockets;

static identity ca, other_ca, leaf;
static char *ca_pem, *other_pem;

static void extension(X509 *c, X509 *issuer, int nid, const char *value) {
    X509V3_CTX v;
    X509V3_set_ctx(&v, issuer, c, NULL, NULL, 0);
    X509_EXTENSION *e = X509V3_EXT_conf_nid(NULL, &v, nid, value);
    CHECK(e && X509_add_ext(c, e, -1));
    X509_EXTENSION_free(e);
}

// by NULL makes a self-signed CA.
static identity make(const identity *by, const char *cn) {
    static long serial;
    identity id = {X509_new(), EVP_EC_gen("P-256")};
    CHECK(id.cert && id.key && X509_set_version(id.cert, X509_VERSION_3));
    CHECK(ASN1_INTEGER_set(X509_get_serialNumber(id.cert), ++serial));
    CHECK(X509_gmtime_adj(X509_getm_notBefore(id.cert), -3600));
    CHECK(X509_gmtime_adj(X509_getm_notAfter(id.cert), 3600));
    CHECK(X509_NAME_add_entry_by_txt(X509_get_subject_name(id.cert), "CN", MBSTRING_ASC,
                                     (const unsigned char *)cn, -1, -1, 0));
    CHECK(X509_set_pubkey(id.cert, id.key));
    X509 *issuer = by ? by->cert : id.cert;
    CHECK(X509_set_issuer_name(id.cert, X509_get_subject_name(issuer)));
    extension(id.cert, issuer, NID_basic_constraints, by ? "critical,CA:FALSE" : "critical,CA:TRUE");
    if (by) extension(id.cert, issuer, NID_subject_alt_name, "DNS:" PEER);
    CHECK(X509_sign(id.cert, by ? by->key : id.key, EVP_sha256()));
    return id;
}

static void drop(identity id) { X509_free(id.cert); EVP_PKEY_free(id.key); }

static char *text(X509 *cert) {
    BIO *b = BIO_new(BIO_s_mem());
    CHECK(b && PEM_write_bio_X509(b, cert));
    char *data, *copy;
    long n = BIO_get_mem_data(b, &data);
    CHECK(n > 0 && (copy = calloc(1, (size_t)n + 1)));
    memcpy(copy, data, (size_t)n);
    BIO_free(b);
    return copy;
}

static void nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL);
    CHECK(flags != -1 && !fcntl(fd, F_SETFL, flags | O_NONBLOCK));
}

// Darwin also reports an internal bit here once write(2) has been used.
static int mode(int fd) {
    int flags = fcntl(fd, F_GETFL);
    CHECK(flags != -1);
    return flags & (O_ACCMODE | O_NONBLOCK | O_APPEND | O_ASYNC);
}

// Both ends start out blocking.
static sockets open_pair(void) {
    int fd[2];
    CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, fd));
    return (sockets){fd[0], fd[1]};
}

// Nothing to read, and the other end is still open: EOF would give 0.
static int silent(int fd) {
    char byte;
    return recv(fd, &byte, 1, MSG_DONTWAIT | MSG_PEEK) == -1 &&
           (errno == EAGAIN || errno == EWOULDBLOCK);
}

static void drain(int fd) {
    char buffer[4096];
    ssize_t n;
    while ((n = recv(fd, buffer, sizeof buffer, MSG_DONTWAIT)) > 0) {}
    CHECK(n == -1 && (errno == EAGAIN || errno == EWOULDBLOCK));
}

// The caller still owns working sockets, and is the one who closes them.
static void still_open(sockets s, int before) {
    char got[2] = {0};
    CHECK(mode(s.near) == before);
    drain(s.near);
    drain(s.far);
    CHECK(send(s.near, "up", 2, MSG_DONTWAIT) == 2);
    CHECK(recv(s.far, got, 2, MSG_DONTWAIT) == 2 && !memcmp(got, "up", 2));
    CHECK(send(s.far, "dn", 2, MSG_DONTWAIT) == 2);
    CHECK(recv(s.near, got, 2, MSG_DONTWAIT) == 2 && !memcmp(got, "dn", 2));
}

static void close_pair(sockets s) {
    CHECK(!close(s.near));
    char byte;
    CHECK(recv(s.far, &byte, 1, MSG_DONTWAIT) == 0); // no other descriptor was left open
    CHECK(!close(s.far));
}

static SSL *serve(int fd, int version) {
    SSL_CTX *c = SSL_CTX_new(TLS_server_method());
    CHECK(c && SSL_CTX_set_min_proto_version(c, version) &&
          SSL_CTX_set_max_proto_version(c, version));
    CHECK(SSL_CTX_use_certificate(c, leaf.cert) && SSL_CTX_use_PrivateKey(c, leaf.key));
    SSL *ssl = SSL_new(c);
    BIO *bio = BIO_new_socket(fd, BIO_NOCLOSE);
    CHECK(ssl && bio);
    SSL_set_bio(ssl, bio, bio);
    SSL_set_accept_state(ssl);
    SSL_CTX_free(c);
    return ssl;
}

static double now(void) {
    struct timespec t;
    CHECK(!clock_gettime(CLOCK_MONOTONIC, &t));
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

// Until the client has ended, and the server too if the client is READY.
static aa_tls_client_status run(SSL *client, SSL *server, int fd) {
    double deadline = now() + 10;
    int waited = 0;
    while (now() < deadline) {
        aa_tls_client_status r = aa_tls_client_handshake(client);
        if (r == AA_TLS_CLIENT_FAILED) return r;
        waited |= r == AA_TLS_CLIENT_WANT_READ;
        int s = SSL_do_handshake(server);
        ERR_clear_error();
        if (r == AA_TLS_CLIENT_READY && s == 1) {
            CHECK(waited);
            return r;
        }
        if (r != AA_TLS_CLIENT_READY) { // as a caller waits
            struct pollfd p = {fd, r == AA_TLS_CLIENT_WANT_READ ? POLLIN : POLLOUT, 0};
            CHECK(poll(&p, 1, 100) >= 0);
        }
    }
    CHECK(!"handshake did not end in time");
    return AA_TLS_CLIENT_FAILED;
}

static void accepts(int version) {
    sockets s = open_pair();
    nonblocking(s.near);
    nonblocking(s.far);
    int before = mode(s.near);
    // Neither has to outlive aa_tls_client_new.
    char *pem = strdup(ca_pem), *peer = strdup(PEER);
    CHECK(pem && peer);
    SSL *client = aa_tls_client_new(s.near, peer, pem, strlen(pem));
    CHECK(client && silent(s.far));
    memset(pem, 'x', strlen(pem));
    memset(peer, 'x', strlen(peer));
    free(pem);
    free(peer);

    SSL *server = serve(s.far, version);
    aa_session session;
    CHECK(!aa_tls_session(client, PEER, HOST, &session));
    CHECK(run(client, server, s.near) == AA_TLS_CLIENT_READY);
    CHECK(aa_tls_client_handshake(client) == AA_TLS_CLIENT_READY);
    CHECK(aa_tls_session(client, PEER, HOST, &session));
    CHECK(session.tls_version == (uint32_t)version && session.id);
    const char *sni = SSL_get_servername(server, TLSEXT_NAMETYPE_host_name);
    CHECK(sni && !strcmp(sni, PEER));

    char got[4];
    CHECK(SSL_write(client, "ping", 4) == 4 && SSL_read(server, got, 4) == 4);
    CHECK(!memcmp(got, "ping", 4));
    CHECK(SSL_write(server, "pong", 4) == 4 && SSL_read(client, got, 4) == 4);
    CHECK(!memcmp(got, "pong", 4));

    CHECK(silent(s.far));
    aa_tls_client_free(client);
    CHECK(silent(s.far)); // neither close_notify nor end of stream
    SSL_free(server);
    still_open(s, before);
    close_pair(s);
    puts("accepted: handshake, session, data, and the socket outlives free");
}

static void wrong_anchor(int version) {
    sockets s = open_pair();
    nonblocking(s.near);
    nonblocking(s.far);
    int before = mode(s.near);
    SSL *client = aa_tls_client_new(s.near, PEER, other_pem, strlen(other_pem));
    SSL *server = serve(s.far, version);
    CHECK(client && run(client, server, s.near) == AA_TLS_CLIENT_FAILED);
    CHECK(SSL_get_verify_result(client) == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);
    drain(s.far); // the alert
    aa_session session;
    CHECK(aa_tls_client_handshake(client) == AA_TLS_CLIENT_FAILED);
    CHECK(!aa_tls_session(client, PEER, HOST, &session));
    CHECK(silent(s.far));
    aa_tls_client_free(client);
    CHECK(silent(s.far));
    SSL_free(server);
    still_open(s, before);
    close_pair(s);
    puts("refused: wrong anchor, and the socket outlives free");
}

static void blocking(void) {
    sockets s = open_pair();
    int before = mode(s.near);
    CHECK(!(before & O_NONBLOCK));
    CHECK(!aa_tls_client_new(s.near, PEER, ca_pem, strlen(ca_pem)));
    CHECK(silent(s.far));
    still_open(s, before);
    // The mode was the only reason.
    nonblocking(s.near);
    before = mode(s.near);
    SSL *client = aa_tls_client_new(s.near, PEER, ca_pem, strlen(ca_pem));
    CHECK(client);
    aa_tls_client_free(client); // before any handshake
    CHECK(silent(s.far));
    still_open(s, before);
    close_pair(s);
    puts("refused: blocking descriptor, left open and unchanged");
}

int main(void) {
    CHECK(signal(SIGPIPE, SIG_IGN) != SIG_ERR);
    // Ignore any openssl.cnf on the host.
    CHECK(OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, NULL));
    puts(OpenSSL_version(OPENSSL_VERSION));
    ca = make(NULL, "AirAlpha test CA");
    other_ca = make(NULL, "Unrelated test CA");
    leaf = make(&ca, "receiver");
    ca_pem = text(ca.cert);
    other_pem = text(other_ca.cert);

    blocking();
    for (int v = TLS1_2_VERSION; v <= TLS1_3_VERSION; ++v) {
        puts(v == TLS1_3_VERSION ? "TLS 1.3" : "TLS 1.2");
        accepts(v);
        wrong_anchor(v);
    }

    drop(ca); drop(other_ca); drop(leaf);
    free(ca_pem); free(other_pem);
    puts("PASS");
    return 0;
}
