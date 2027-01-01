// AA_TLS_ANYONE in aa_tls_client and aa_tls_session, against an OpenSSL server over
// in-memory BIO pairs. No sockets or files. Run by test_tls_open.py.
#include "tls_client.h"
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, #x); ERR_print_errors_fp(stderr); exit(1); } } while (0)
#define HOST "[fe80::1]:8770"

typedef struct { X509 *cert; EVP_PKEY *key; char *pem; } identity;
typedef struct { SSL *client, *server; } link_;

// Self-signed. names may be NULL.
static identity make(const char *names) {
    identity id = {X509_new(), EVP_EC_gen("P-256"), NULL};
    X509_NAME *n = X509_get_subject_name(id.cert);
    CHECK(id.key && X509_set_version(id.cert, X509_VERSION_3));
    CHECK(ASN1_INTEGER_set(X509_get_serialNumber(id.cert), 1));
    CHECK(X509_gmtime_adj(X509_getm_notBefore(id.cert), -60));
    CHECK(X509_gmtime_adj(X509_getm_notAfter(id.cert), 3600));
    CHECK(X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)"*", -1, -1, 0));
    CHECK(X509_set_issuer_name(id.cert, n) && X509_set_pubkey(id.cert, id.key));
    if (names) {
        X509_EXTENSION *e = X509V3_EXT_conf_nid(NULL, NULL, NID_subject_alt_name, names);
        CHECK(e && X509_add_ext(id.cert, e, -1));
        X509_EXTENSION_free(e);
    }
    CHECK(X509_sign(id.cert, id.key, EVP_sha256()));
    BIO *b = BIO_new(BIO_s_mem());
    char *data;
    CHECK(PEM_write_bio_X509(b, id.cert));
    long size = BIO_get_mem_data(b, &data);
    CHECK((id.pem = calloc(1, (size_t)size + 1)));
    memcpy(id.pem, data, (size_t)size);
    BIO_free(b);
    return id;
}
static void drop(identity id) { X509_free(id.cert); EVP_PKEY_free(id.key); free(id.pem); }

static int any(int ok, X509_STORE_CTX *c) { (void)ok; (void)c; return 1; }

// The server insists on a client certificate, as a receiver may.
static link_ prepare(const identity *server, int version, const char *peer, const char *pem) {
    link_ l = {0};
    BIO *near, *far;
    CHECK(BIO_new_bio_pair(&near, 0, &far, 0));
    l.client = aa_tls_client_new_bio(near, peer, pem, pem ? strlen(pem) : 0);
    CHECK(l.client);
    SSL_CTX *c = SSL_CTX_new(TLS_server_method());
    CHECK(c && SSL_CTX_set_min_proto_version(c, version) && SSL_CTX_set_max_proto_version(c, version));
    CHECK(SSL_CTX_use_certificate(c, server->cert) && SSL_CTX_use_PrivateKey(c, server->key));
    SSL_CTX_set_verify(c, SSL_VERIFY_PEER | (pem ? SSL_VERIFY_FAIL_IF_NO_PEER_CERT : 0), any);
    CHECK((l.server = SSL_new(c)));
    SSL_set_bio(l.server, far, far);
    SSL_set_accept_state(l.server);
    SSL_CTX_free(c);
    return l;
}

static aa_tls_client_status shake(link_ *l) {
    aa_tls_client_status s = AA_TLS_CLIENT_FAILED;
    for (int i = 0; i < 20; ++i) {
        s = aa_tls_client_handshake(l->client);
        if (s == AA_TLS_CLIENT_FAILED) break;
        SSL_do_handshake(l->server);
        if (s == AA_TLS_CLIENT_READY && SSL_is_init_finished(l->server)) break;
    }
    ERR_clear_error();
    return s;
}
static void end(link_ l) { aa_tls_client_free(l.client); SSL_free(l.server); ERR_clear_error(); }

static SSL *opened(const char *peer, const char *pem, size_t n) {
    BIO *near, *far;
    CHECK(BIO_new_bio_pair(&near, 0, &far, 0));
    SSL *ssl = aa_tls_client_new_bio(near, peer, pem, n); // takes near
    BIO_free(far);
    return ssl;
}
static int refused(const char *peer, const char *pem, size_t n) {
    SSL *ssl = opened(peer, pem, n);
    aa_tls_client_free(ssl);
    return !ssl && !ERR_peek_error();
}

static void works(int version, const identity *phone, const char *own) {
    aa_session one, two, no;
    link_ a = prepare(phone, version, AA_TLS_ANYONE, own);
    CHECK(aa_tls_is_open(a.client) && !aa_tls_is_open(a.server) && !aa_tls_is_open(NULL));
    CHECK(!aa_tls_session(a.client, AA_TLS_ANYONE, HOST, &no)); // not before the handshake
    CHECK(shake(&a) == AA_TLS_CLIENT_READY && SSL_version(a.client) == version);
    CHECK(SSL_get_servername_type(a.server) == -1);
    CHECK(aa_tls_session(a.client, AA_TLS_ANYONE, HOST, &one) && one.auth == AA_AUTH_OPEN);
    // Never reported as verified, also if the certificate has the name.
    CHECK(!aa_tls_session(a.client, "phone.test", HOST, &no) && !no.id && !no.auth);
    // The receiver got our certificate, and it says nothing but the product name.
    X509 *shown = SSL_get0_peer_certificate(a.server);
    char name[64];
    CHECK(shown && X509_NAME_oneline(X509_get_subject_name(shown), name, sizeof name));
    CHECK(!strcmp(name, "/CN=AirAlpha") && X509_check_private_key(shown, SSL_get_privatekey(a.client)));

    link_ b = prepare(phone, version, AA_TLS_ANYONE, own);
    CHECK(shake(&b) == AA_TLS_CLIENT_READY);
    CHECK(aa_tls_session(b.client, AA_TLS_ANYONE, HOST, &two) && two.id != one.id);
    CHECK(!memcmp(one.peer_key, two.peer_key, sizeof one.peer_key));
    CHECK(!X509_cmp(shown, SSL_get0_peer_certificate(b.server)));
    end(a); end(b);

    // The strict way stays strict.
    identity ca = make(NULL);
    link_ c = prepare(phone, version, "phone.test", ca.pem);
    CHECK(!aa_tls_is_open(c.client) && shake(&c) == AA_TLS_CLIENT_FAILED);
    end(c);
    c = prepare(phone, version, "phone.test", phone->pem); // its own anchor
    SSL_set_verify(c.server, SSL_VERIFY_NONE, NULL);
    CHECK(shake(&c) == AA_TLS_CLIENT_READY);
    CHECK(aa_tls_session(c.client, "phone.test", HOST, &no) && no.auth == AA_AUTH_CHAIN);
    CHECK(!aa_tls_session(c.client, AA_TLS_ANYONE, HOST, &no) && !no.id);
    end(c);
    drop(ca);
}

int main(void) {
    CHECK(OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, NULL));
    char own[AA_TLS_IDENTITY_MAX], other[AA_TLS_IDENTITY_MAX], both[2 * AA_TLS_IDENTITY_MAX];
    size_t n = aa_tls_identity_new(own);
    CHECK(n && n == strlen(own) && aa_tls_identity_new(other) && strcmp(own, other));
    CHECK(!aa_tls_identity_new(NULL) && !ERR_peek_error());
    identity phone = make("DNS:phone.test");

    CHECK(refused(AA_TLS_ANYONE, NULL, 1) && refused(AA_TLS_ANYONE, own, 0));
    CHECK(refused("phone.test", NULL, 0));
    CHECK(refused(AA_TLS_ANYONE, phone.pem, strlen(phone.pem))); // anchors
    CHECK(refused(AA_TLS_ANYONE, own, n / 2) && refused(AA_TLS_ANYONE, own, n - 40));
    CHECK(refused("phone.test", own, n) && refused("*.test", phone.pem, strlen(phone.pem)));
    snprintf(both, sizeof both, "%s%s", own, phone.pem);
    CHECK(refused(AA_TLS_ANYONE, both, strlen(both)));
    strcpy(strstr(both, "-----BEGIN CERTIFICATE"), strstr(other, "-----BEGIN CERTIFICATE"));
    CHECK(refused(AA_TLS_ANYONE, both, strlen(both))); // certificate of another key
    puts("refused: anchors as identity, identity as anchors, truncated, extra, other key");
    for (int v = TLS1_2_VERSION; v <= TLS1_3_VERSION; ++v) {
        works(v, &phone, own);
        link_ none = prepare(&phone, v, AA_TLS_ANYONE, NULL);
        CHECK(shake(&none) == AA_TLS_CLIENT_READY && !SSL_get0_peer_certificate(none.server));
        aa_session s;
        CHECK(aa_tls_session(none.client, AA_TLS_ANYONE, HOST, &s) && s.auth == AA_AUTH_OPEN);
        end(none);
        printf("TLS 1.%d: open session, client certificate, strict mode unchanged\n", v - 0x301);
    }
    drop(phone);
    return fflush(stdout) ? 1 : 0;
}
