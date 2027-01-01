// aa_tls_client_new_bio through its public interface, against an OpenSSL server over
// in-memory BIO pairs, with keys and certificates made in memory for each run.
// No sockets or files. test_tls_client.c covers configure() in more detail.
// Run by test_tls_client_bio.py.
#include "tls_client.h"
#include <limits.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, #x); ERR_print_errors_fp(stderr); exit(1); } } while (0)
#define PEER "receiver.test"
#define HOST "[fe80::1]:8770"

typedef struct { X509 *cert; EVP_PKEY *key; } identity;
// near belongs to the client. The test holds a second reference to it, so that a
// missing or a repeated free shows in freed without touching freed memory.
typedef struct { SSL *client, *server; BIO *near, *far; } link_;

static identity ca, other_ca, unrelated, good;
static char *ca_pem, *other_pem, *unrelated_pem;
static int freed;     // near BIOs destroyed
static int transfers; // reads and writes on near BIOs

// Allocations until one fails, and with lasting all after it. Negative: none fails.
static long countdown = -1;
static int lasting;
static int fails(void) {
    if (countdown < 0) return 0;
    if (countdown) { --countdown; return 0; }
    if (!lasting) countdown = -1;
    return 1;
}
static void *allocate(size_t n, const char *file, int line) {
    (void)file; (void)line;
    return fails() ? NULL : malloc(n);
}
static void *reallocate(void *p, size_t n, const char *file, int line) {
    (void)file; (void)line;
    return fails() ? NULL : realloc(p, n);
}
static void release(void *p, const char *file, int line) { (void)file; (void)line; free(p); }

static long watch(BIO *b, int op, const char *p, size_t n, int i, long l, int r, size_t *done) {
    (void)b; (void)p; (void)n; (void)i; (void)l; (void)done;
    if (op == BIO_CB_FREE) ++freed;
    if (op == BIO_CB_READ || op == BIO_CB_WRITE) ++transfers;
    return r;
}

static void extension(X509 *c, X509 *issuer, int nid, const char *value) {
    X509V3_CTX v;
    X509V3_set_ctx(&v, issuer, c, NULL, NULL, 0);
    X509_EXTENSION *e = X509V3_EXT_conf_nid(NULL, &v, nid, value);
    CHECK(e && X509_add_ext(c, e, -1));
    X509_EXTENSION_free(e);
}

// by NULL makes a self-signed CA.
static identity make(const identity *by, const char *cn, const char *san) {
    static long serial;
    identity id = {X509_new(), EVP_EC_gen("P-256")};
    CHECK(id.cert && id.key && X509_set_version(id.cert, X509_VERSION_3));
    CHECK(ASN1_INTEGER_set(X509_get_serialNumber(id.cert), ++serial));
    CHECK(X509_gmtime_adj(X509_getm_notBefore(id.cert), -3600));
    CHECK(X509_gmtime_adj(X509_getm_notAfter(id.cert), 3600));
    X509_NAME *name = X509_NAME_new();
    CHECK(name && X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                             (const unsigned char *)cn, -1, -1, 0));
    CHECK(X509_set_subject_name(id.cert, name));
    X509_NAME_free(name);
    X509 *issuer = by ? by->cert : id.cert;
    CHECK(X509_set_pubkey(id.cert, id.key));
    CHECK(X509_set_issuer_name(id.cert, X509_get_subject_name(issuer)));
    extension(id.cert, issuer, NID_basic_constraints, by ? "critical,CA:FALSE" : "critical,CA:TRUE");
    if (san) extension(id.cert, issuer, NID_subject_alt_name, san);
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

// room limits the bytes in flight, 0 is the default size.
static void pair(BIO **near, BIO **far, size_t room) {
    CHECK(BIO_new_bio_pair(near, room, far, room));
    BIO_set_callback_ex(*near, watch);
    CHECK(BIO_up_ref(*near));
    freed = transfers = 0;
}

static link_ prepare(const identity *server, int version, const char *peer, const char *pem,
                     size_t room) {
    link_ l;
    pair(&l.near, &l.far, room);
    l.client = aa_tls_client_new_bio(l.near, peer, pem, strlen(pem));
    CHECK(l.client && !freed && !transfers && !BIO_ctrl_pending(l.far));
    CHECK(SSL_get_rbio(l.client) == l.near && SSL_get_wbio(l.client) == l.near);
    CHECK(SSL_get_verify_mode(l.client) == SSL_VERIFY_PEER && !SSL_get_verify_callback(l.client));
    CHECK(SSL_get_min_proto_version(l.client) == TLS1_2_VERSION);
    CHECK(SSL_get_options(l.client) & SSL_OP_NO_RENEGOTIATION);

    SSL_CTX *c = SSL_CTX_new(TLS_server_method());
    CHECK(c);
    if (version < TLS1_2_VERSION) SSL_CTX_set_security_level(c, 0);
    CHECK(SSL_CTX_set_min_proto_version(c, version) && SSL_CTX_set_max_proto_version(c, version));
    CHECK(SSL_CTX_use_certificate(c, server->cert) && SSL_CTX_use_PrivateKey(c, server->key));
    CHECK(SSL_CTX_set_num_tickets(c, 0)); // they would block the server in a small room
    CHECK((l.server = SSL_new(c)));
    SSL_set_bio(l.server, l.far, l.far);
    SSL_set_accept_state(l.server);
    SSL_CTX_free(c);
    return l;
}

// The client held exactly one reference, and sends nothing when freed.
static void finish(link_ l) {
    size_t sent = BIO_ctrl_pending(l.far);
    int before = transfers;
    aa_tls_client_free(l.client);
    CHECK(!freed && transfers == before && BIO_ctrl_pending(l.far) == sent);
    CHECK(BIO_free(l.near) && freed == 1);
    SSL_free(l.server);
}

static aa_tls_client_status run(link_ l, int *reads, int *writes) {
    for (int i = 0; i < 2000; ++i) {
        aa_tls_client_status r = aa_tls_client_handshake(l.client);
        CHECK(!ERR_peek_error());
        if (r == AA_TLS_CLIENT_FAILED) return r;
        *reads += r == AA_TLS_CLIENT_WANT_READ;
        *writes += r == AA_TLS_CLIENT_WANT_WRITE;
        int s = SSL_do_handshake(l.server);
        ERR_clear_error();
        if (r == AA_TLS_CLIENT_READY && s == 1) return r;
    }
    CHECK(!"handshake did not end");
    return AA_TLS_CLIENT_FAILED;
}

static void stays_failed(link_ l) {
    aa_session s;
    int before = transfers;
    CHECK(aa_tls_client_handshake(l.client) == AA_TLS_CLIENT_FAILED && transfers == before);
    CHECK(!aa_tls_session(l.client, PEER, HOST, &s));
}

static void accepts(int version, const char *peer, size_t room) {
    link_ l = prepare(&good, version, peer, ca_pem, room);
    aa_session s;
    char got[4];
    int reads = 0, writes = 0;
    CHECK(!aa_tls_session(l.client, peer, HOST, &s));
    CHECK(run(l, &reads, &writes) == AA_TLS_CLIENT_READY && reads && (!room || writes));
    int before = transfers;
    CHECK(aa_tls_client_handshake(l.client) == AA_TLS_CLIENT_READY && transfers == before);
    CHECK(aa_tls_session(l.client, peer, HOST, &s) && s.tls_version == (uint32_t)version);
    const char *sni = SSL_get_servername(l.server, TLSEXT_NAMETYPE_host_name);
    CHECK(strcmp(peer, PEER) ? !sni : sni && !strcmp(sni, PEER));
    CHECK(SSL_write(l.client, "ping", 4) == 4 && SSL_read(l.server, got, 4) == 4);
    CHECK(!memcmp(got, "ping", 4));
    CHECK(SSL_write(l.server, "pong", 4) == 4 && SSL_read(l.client, got, 4) == 4);
    CHECK(!memcmp(got, "pong", 4));
    finish(l);
    printf("accepted: %s, room %zu\n", peer, room);
}

// error: the expected verification error, 0 for any, -1 if it fails before that.
static void refuses(const char *what, int version, const char *peer, const char *pem, long error) {
    link_ l = prepare(&good, version, peer, pem, 0);
    int reads = 0, writes = 0;
    CHECK(run(l, &reads, &writes) == AA_TLS_CLIENT_FAILED);
    long found = SSL_get_verify_result(l.client);
    CHECK(error > 0 ? found == error : error < 0 || found != X509_V_OK);
    stays_failed(l);
    finish(l);
    printf("refused: %s\n", what);
}

static void retries(int version) {
    // Nothing to read: each step asks again and repeats no bytes.
    link_ l = prepare(&good, version, PEER, ca_pem, 0);
    CHECK(aa_tls_client_handshake(l.client) == AA_TLS_CLIENT_WANT_READ);
    CHECK(BIO_should_read(l.near));
    size_t hello = BIO_ctrl_pending(l.far);
    CHECK(hello);
    for (int i = 0; i < 3; ++i)
        CHECK(aa_tls_client_handshake(l.client) == AA_TLS_CLIENT_WANT_READ);
    CHECK(BIO_ctrl_pending(l.far) == hello);
    int reads = 0, writes = 0;
    CHECK(run(l, &reads, &writes) == AA_TLS_CLIENT_READY);
    finish(l);

    // No room to write, then the same connection completes.
    l = prepare(&good, version, PEER, ca_pem, 64);
    for (int i = 0; i < 3; ++i) {
        CHECK(aa_tls_client_handshake(l.client) == AA_TLS_CLIENT_WANT_WRITE);
        CHECK(BIO_should_write(l.near) && BIO_ctrl_pending(l.far) == 64);
    }
    CHECK(run(l, &reads, &writes) == AA_TLS_CLIENT_READY);
    finish(l);

    // No retry flag: the end of the transport is final.
    l = prepare(&good, version, PEER, ca_pem, 0);
    CHECK(aa_tls_client_handshake(l.client) == AA_TLS_CLIENT_WANT_READ);
    CHECK(BIO_shutdown_wr(l.far) == 1);
    CHECK(aa_tls_client_handshake(l.client) == AA_TLS_CLIENT_FAILED);
    stays_failed(l);
    finish(l);

    // Freed in the middle of a handshake.
    l = prepare(&good, version, PEER, ca_pem, 64);
    CHECK(aa_tls_client_handshake(l.client) == AA_TLS_CLIENT_WANT_WRITE);
    finish(l);
    puts("retry: read, write, end of transport, free before the end");
}

// NULL is returned, and the one reference is gone without any I/O.
static void consumes(const char *what, const char *peer, const char *pem, size_t size) {
    BIO *near, *far;
    pair(&near, &far, 0);
    ERR_clear_error();
    ERR_raise(ERR_LIB_USER, 1); // an earlier error of the caller stays, and is the only one
    unsigned long mine = ERR_peek_error();
    CHECK(!aa_tls_client_new_bio(near, peer, pem, size));
    CHECK(ERR_get_error() == mine && !ERR_peek_error());
    CHECK(!freed && !transfers && !BIO_ctrl_pending(far));
    CHECK(BIO_free(near) && freed == 1);
    BIO_free(far);

    // As callers use it, with no other reference.
    pair(&near, &far, 0);
    BIO_free(near);
    CHECK(!freed && !aa_tls_client_new_bio(near, peer, pem, size) && freed == 1);
    BIO_free(far);
    printf("consumed: %s\n", what);
}

static void ownership(void) {
    size_t n = strlen(ca_pem);
    BIO *near, *far;
    CHECK(!aa_tls_client_new_bio(NULL, PEER, ca_pem, n));
    consumes("NULL peer", NULL, ca_pem, n);
    consumes("empty peer", "", ca_pem, n);
    consumes("wildcard peer", "*.test", ca_pem, n);
    consumes("NULL anchors", PEER, NULL, 0);
    consumes("empty anchors", PEER, "", 0);
    consumes("truncated anchors", PEER, ca_pem, n / 2);
    consumes("too large anchors", PEER, ca_pem, (size_t)INT_MAX + 1);

    // Success, with no other reference.
    pair(&near, &far, 0);
    BIO_free(near);
    SSL *ssl = aa_tls_client_new_bio(near, PEER, ca_pem, n);
    CHECK(ssl && !freed);
    aa_tls_client_free(ssl);
    CHECK(freed == 1);
    BIO_free(far);

    // Each allocation in the call fails, alone and with all that follow, also those in
    // SSL_set_connect_state, which returns void.
    const long many = 1000000;
    pair(&near, &far, 0);
    countdown = many;
    ssl = aa_tls_client_new_bio(near, PEER, ca_pem, n);
    long total = many - countdown;
    countdown = -1;
    CHECK(ssl && total > 0 && total < many);
    aa_tls_client_free(ssl);
    CHECK(BIO_free(near) && freed == 1);
    BIO_free(far);

    // Where OpenSSL can do without the memory, the connection must still verify and start.
    long failures = 0;
    for (long i = 0; i < 2 * total; ++i) {
        long at = i % total;
        lasting = i >= total;
        pair(&near, &far, 0);
        ERR_raise(ERR_LIB_USER, 1);
        unsigned long mine = ERR_peek_error();
        countdown = at;
        ssl = aa_tls_client_new_bio(near, PEER, ca_pem, n);
        CHECK(countdown == (lasting ? 0 : -1));
        countdown = -1;
        // OpenSSL may empty the queue itself when memory stays short. Nothing is added.
        unsigned long left = ERR_get_error();
        CHECK((left == mine || (lasting && !left)) && !ERR_peek_error());
        CHECK(!freed && !transfers);
        if (ssl) {
            const char *name = X509_VERIFY_PARAM_get0_host(SSL_get0_param(ssl), 0);
            CHECK(SSL_get_verify_mode(ssl) == SSL_VERIFY_PEER && name && !strcmp(name, PEER));
            CHECK(SSL_get_rbio(ssl) == near && SSL_get_wbio(ssl) == near);
            CHECK(aa_tls_client_handshake(ssl) == AA_TLS_CLIENT_WANT_READ);
            CHECK(BIO_ctrl_pending(far));
        } else {
            ++failures;
        }
        aa_tls_client_free(ssl);
        CHECK(!freed && BIO_free(near) && freed == 1);
        BIO_free(far);
        ERR_clear_error();
    }
    lasting = 0;
    CHECK(failures);
    printf("consumed: %ld allocations failed in turn, alone and lasting, %ld calls returned NULL\n", total, failures);
}

int main(void) {
    CHECK(CRYPTO_set_mem_functions(allocate, reallocate, release));
    // Ignore any openssl.cnf on the host.
    CHECK(OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, NULL));
    puts(OpenSSL_version(OPENSSL_VERSION));
    ca = make(NULL, "AirAlpha test CA", NULL);
    // Same name, other key: refused by signature, not only by lookup.
    other_ca = make(NULL, "AirAlpha test CA", NULL);
    unrelated = make(NULL, "unrelated CA", NULL);
    good = make(&ca, "Common Name", "DNS:" PEER ",IP:192.0.2.7");
    ca_pem = text(ca.cert);
    other_pem = text(other_ca.cert);
    unrelated_pem = text(unrelated.cert);

    for (int v = TLS1_2_VERSION; v <= TLS1_3_VERSION; ++v) {
        puts(v == TLS1_3_VERSION ? "TLS 1.3" : "TLS 1.2");
        accepts(v, PEER, 0);
        accepts(v, PEER, 64); // blocks in both directions
        accepts(v, "192.0.2.7", 0);
        refuses("wrong name", v, "other.test", ca_pem, X509_V_ERR_HOSTNAME_MISMATCH);
        refuses("subdomain", v, "a." PEER, ca_pem, X509_V_ERR_HOSTNAME_MISMATCH);
        refuses("wrong address", v, "192.0.2.8", ca_pem, X509_V_ERR_IP_ADDRESS_MISMATCH);
        refuses("wrong anchor", v, PEER, unrelated_pem,
                X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);
        refuses("wrong anchor of the same name", v, PEER, other_pem, 0);
        retries(v);
    }
    refuses("TLS 1.1", TLS1_1_VERSION, PEER, ca_pem, -1);
    ownership();

    drop(ca); drop(other_ca); drop(unrelated); drop(good);
    free(ca_pem); free(other_pem); free(unrelated_pem);
    puts("PASS");
    return 0;
}
