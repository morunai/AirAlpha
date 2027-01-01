#include "endpoint_send.h"
#include <openssl/crypto.h>
#include <openssl/x509_vfy.h>
#include <unistd.h>

static aa_send_result send_as_verified(SSL *ssl, aa_send_request q, aa_send_work *work,
                                       aa_send_confirm confirm) {
    // What the handshake was told to require, not what the certificate says.
    X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
    const char *host = X509_VERIFY_PARAM_get0_host(param, 0); // owned by ssl
    char *ip = X509_VERIFY_PARAM_get1_ip_asc(param);
    aa_send_result out = {.stop = AA_SEND_FAILED};
    if (!host != !ip && !X509_VERIFY_PARAM_get0_host(param, 1)) {
        q.ssl = ssl;
        q.peer = host ? host : ip;
        out = aa_send_photo_confirmed(&q, work, confirm);
    }
    OPENSSL_free(ip);
    return out;
}

aa_send_result aa_endpoint_send(aa_endpoint_tls_connection *c, const aa_send_request *req,
                                aa_send_work *work, aa_send_confirm confirm) {
    aa_send_result out = {.stop = AA_SEND_ARGUMENT};
    if (!c) return out;
    const aa_endpoint_tls_connection own = *c;
    *c = (aa_endpoint_tls_connection){.ssl = NULL, .fd = -1};
    if (own.ssl && own.fd >= 0 && SSL_get_fd(own.ssl) == own.fd && req && !req->ssl && !req->peer)
        out = send_as_verified(own.ssl, *req, work, confirm);
    aa_tls_client_free(own.ssl);     // uses the socket, so before close
    if (own.fd >= 0) close(own.fd);  // once: after EINTR the number may belong to others
    return out;
}
