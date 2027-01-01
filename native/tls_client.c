#include "tls_client.h"
#include <fcntl.h>
#include <limits.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>
#include <string.h>
#include <sys/socket.h>

static int refuse_password(char *buf, int size, int writing, void *ctx) {
    (void)buf; (void)size; (void)writing; (void)ctx;
    return -1; // the default one would ask on the terminal
}

// PEM_read_bio_X509 would skip unknown text and accept TRUSTED CERTIFICATE, whose
// extra trust settings can make any certificate an anchor.
static int add_anchor(X509_STORE *store, BIO *in) {
    char *name = NULL, *header = NULL;
    unsigned char *der = NULL;
    long size = 0;
    X509 *cert = NULL;
    int ok = 0;
    if (PEM_read_bio(in, &name, &header, &der, &size) && !strcmp(name, "CERTIFICATE") &&
        !header[0]) {
        const unsigned char *p = der;
        cert = d2i_X509(NULL, &p, size);
        ok = cert && p == der + size && X509_STORE_add_cert(store, cert) == 1;
    }
    X509_free(cert);
    OPENSSL_free(name);
    OPENSSL_free(header);
    OPENSSL_free(der);
    return ok;
}

static int add_anchors(X509_STORE *store, const char *pem, size_t size) {
    static const char begin[] = "-----BEGIN CERTIFICATE-----";
    int found = 0;
    if (!store || !pem || size > INT_MAX) return 0;
    for (;;) {
        while (size && memchr(" \t\r\n", *pem, 4)) { ++pem; --size; }
        if (!size) return found;
        if (size < sizeof begin - 1 || memcmp(pem, begin, sizeof begin - 1)) return 0;
        BIO *in = BIO_new_mem_buf(pem, (int)size);
        int ok = in && add_anchor(store, in);
        size_t left = ok ? BIO_ctrl_pending(in) : 0;
        BIO_free(in);
        if (!ok || left >= size) return 0;
        pem += size - left;
        size = left;
        found = 1;
    }
}

static int set_peer(SSL *ssl, const char *peer) {
    X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
    X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_WILDCARDS |
                                           X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);
    ASN1_OCTET_STRING *ip = a2i_IPADDRESS(peer);
    ASN1_OCTET_STRING_free(ip);
    if (ip) return X509_VERIFY_PARAM_set1_ip_asc(param, peer) == 1;
    // An empty name disables the check, a leading dot matches any subdomain, and
    // "*.x" would equal a wildcard entry literally.
    size_t n = strlen(peer);
    if (!n || n > 253 || peer[0] == '.' || peer[n - 1] == '.' ||
        strspn(peer, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.") != n)
        return 0;
    return X509_VERIFY_PARAM_set1_host(param, peer, n) == 1 &&
           SSL_set_tlsext_host_name(ssl, peer) == 1;
}

// Exactly one private key and then its certificate.
static int set_identity(SSL_CTX *ctx, const char *pem, size_t size) {
    if (!pem || !size || size > INT_MAX) return 0;
    BIO *in = BIO_new_mem_buf(pem, (int)size);
    EVP_PKEY *key = in ? PEM_read_bio_PrivateKey(in, NULL, refuse_password, NULL) : NULL;
    X509 *cert = key ? PEM_read_bio_X509(in, NULL, refuse_password, NULL) : NULL;
    int ok = cert && !BIO_ctrl_pending(in) && SSL_CTX_use_certificate(ctx, cert) == 1 &&
             SSL_CTX_use_PrivateKey(ctx, key) == 1 && SSL_CTX_check_private_key(ctx) == 1;
    X509_free(cert);
    EVP_PKEY_free(key);
    BIO_free(in);
    return ok;
}

static int self_sign(X509 *cert, EVP_PKEY *key) {
    unsigned char serial[8];
    X509_NAME *name = X509_get_subject_name(cert);
    // Fixed dates, because the clock of a camera may be wrong.
    if (RAND_bytes(serial, sizeof serial) != 1) return 0;
    serial[0] = (serial[0] & 0x7f) | 0x40; // positive and of full length
    return X509_set_version(cert, X509_VERSION_3) == 1 &&
           ASN1_STRING_set(X509_get_serialNumber(cert), serial, sizeof serial) == 1 &&
           ASN1_TIME_set_string_X509(X509_getm_notBefore(cert), "20200101000000Z") == 1 &&
           ASN1_TIME_set_string_X509(X509_getm_notAfter(cert), "20491231235959Z") == 1 &&
           X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                      (const unsigned char *)"AirAlpha", -1, -1, 0) == 1 &&
           X509_set_issuer_name(cert, name) == 1 && X509_set_pubkey(cert, key) == 1 &&
           X509_sign(cert, key, EVP_sha256()) > 0;
}

size_t aa_tls_identity_new(char out[AA_TLS_IDENTITY_MAX]) {
    if (!out) return 0;
    out[0] = 0;
    if (OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, NULL) != 1) return 0;
    ERR_set_mark();
    EVP_PKEY *key = EVP_EC_gen("P-256");
    X509 *cert = X509_new();
    BIO *mem = BIO_new(BIO_s_secmem());
    size_t size = 0;
    if (key && cert && mem && self_sign(cert, key) &&
        PEM_write_bio_PrivateKey(mem, key, NULL, NULL, 0, NULL, NULL) == 1 &&
        PEM_write_bio_X509(mem, cert) == 1) {
        size_t n = BIO_ctrl_pending(mem);
        if (n < AA_TLS_IDENTITY_MAX && BIO_read(mem, out, (int)n) == (int)n) size = n;
        out[size] = 0;
    }
    BIO_free(mem);
    X509_free(cert);
    EVP_PKEY_free(key);
    ERR_pop_to_mark();
    return size;
}

// Everything but the transport.
static SSL *configure(const char *peer, const char *pem, size_t pem_size) {
    if (!peer || OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, NULL) != 1) return NULL;
    const int open = !strcmp(peer, AA_TLS_ANYONE);
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) return NULL;
    // Set explicitly what a configuration loaded earlier could have changed.
    SSL_CTX_clear_options(ctx, SSL_OP_IGNORE_UNEXPECTED_EOF | SSL_OP_LEGACY_SERVER_CONNECT |
                               SSL_OP_ALLOW_UNSAFE_LEGACY_RENEGOTIATION |
                               SSL_OP_NO_EXTENDED_MASTER_SECRET);
    SSL_CTX_set_options(ctx, SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_TICKET | SSL_OP_NO_COMPRESSION);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_security_level(ctx, 2);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, open ? aa_tls_accept_anyone : NULL);
    SSL *ssl = NULL;
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) == 1 &&
        SSL_CTX_set_max_proto_version(ctx, 0) == 1 &&
        (open ? (!pem && !pem_size) || set_identity(ctx, pem, pem_size)
              : add_anchors(SSL_CTX_get_cert_store(ctx), pem, pem_size)))
        ssl = SSL_new(ctx);
    SSL_CTX_free(ctx); // ssl holds its own reference
    if (!ssl) return NULL;
    // SSL_set_connect_state cannot report a failure, and an SSL it left incomplete must
    // not get a BIO. SSL_clear sets up the same state again and does report it.
    SSL_set_connect_state(ssl);
    if (SSL_clear(ssl) != 1 || (!open && !set_peer(ssl, peer))) {
        SSL_free(ssl);
        return NULL;
    }
    return ssl;
}

static int usable(int fd) {
    struct sockaddr_storage address;
    socklen_t size = sizeof address;
    int flags = fd < 0 ? -1 : fcntl(fd, F_GETFL);
    // A blocking socket could hold a step past any deadline.
    return flags != -1 && (flags & O_NONBLOCK) &&
           !getpeername(fd, (struct sockaddr *)&address, &size);
}

SSL *aa_tls_client_new(int fd, const char *peer, const char *pem, size_t pem_size) {
    if (!usable(fd)) return NULL;
    ERR_set_mark();
    SSL *ssl = configure(peer, pem, pem_size);
    BIO *bio = ssl ? BIO_new_socket(fd, BIO_NOCLOSE) : NULL;
    if (bio) {
        SSL_set_bio(ssl, bio, bio);
    } else {
        SSL_free(ssl);
        ssl = NULL;
    }
    ERR_pop_to_mark();
    return ssl;
}

SSL *aa_tls_client_new_bio(BIO *bio, const char *peer, const char *pem, size_t pem_size) {
    if (!bio) return NULL;
    ERR_set_mark();
    SSL *ssl = configure(peer, pem, pem_size);
    if (ssl)
        SSL_set_bio(ssl, bio, bio); // takes the one reference for both directions
    else
        BIO_free_all(bio); // as SSL_free would
    ERR_pop_to_mark();
    return ssl;
}

static int verified(SSL *ssl) {
    return SSL_is_init_finished(ssl) && SSL_version(ssl) >= TLS1_2_VERSION &&
           SSL_get0_peer_certificate(ssl) &&
           (aa_tls_is_open(ssl) || SSL_get_verify_result(ssl) == X509_V_OK) &&
           !SSL_session_reused(ssl);
}

aa_tls_client_status aa_tls_client_handshake(SSL *ssl) {
    // The shutdown marks also record an earlier failure.
    if (!ssl || SSL_get_shutdown(ssl)) return AA_TLS_CLIENT_FAILED;
    if (!SSL_is_init_finished(ssl)) {
        ERR_clear_error();
        int n = SSL_do_handshake(ssl);
        int kind = n == 1 ? SSL_ERROR_NONE : SSL_get_error(ssl, n);
        ERR_clear_error();
        if (kind == SSL_ERROR_WANT_READ) return AA_TLS_CLIENT_WANT_READ;
        if (kind == SSL_ERROR_WANT_WRITE) return AA_TLS_CLIENT_WANT_WRITE;
    }
    if (verified(ssl)) return AA_TLS_CLIENT_READY;
    SSL_set_shutdown(ssl, SSL_SENT_SHUTDOWN | SSL_RECEIVED_SHUTDOWN);
    return AA_TLS_CLIENT_FAILED;
}

void aa_tls_client_free(SSL *ssl) {
    SSL_free(ssl);
}
