// BoringSSL TLS probe.
//
//   probe tls  <host> <port> <ca.pem> <default|pq>
//   probe cert <leaf.pem> <ca.pem>
//
// tls  : handshake like the SDK does (TLS_client_method + verify against a CA file).
//        default = library defaults (what the SDK does today)
//        pq      = explicitly enable X25519MLKEM768 and, if this BoringSSL has it,
//                  ML-DSA in the accepted signature algorithms.
// cert : X.509-only check (no TLS): can this BoringSSL parse the leaf, extract its
//        public key, and verify the chain? Isolates chain verification from TLS.

#include <openssl/base.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

static std::string last_error() {
  char buf[256];
  uint32_t e = ERR_get_error();
  if (e == 0) return "-";
  ERR_error_string_n(e, buf, sizeof(buf));
  ERR_clear_error();
  return buf;
}

static int connect_tcp(const char *host, const char *port) {
  addrinfo hints{}, *res = nullptr;
  hints.ai_socktype = SOCK_STREAM;
  if (getaddrinfo(host, port, &hints, &res) != 0) return -1;
  int fd = -1;
  for (addrinfo *ai = res; ai; ai = ai->ai_next) {
    fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (fd >= 0 && connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) break;
    if (fd >= 0) close(fd);
    fd = -1;
  }
  freeaddrinfo(res);
  return fd;
}

static int run_tls(const char *host, const char *port, const char *ca, bool pq) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
  SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
  if (!SSL_CTX_load_verify_locations(ctx, ca, nullptr)) {
    printf("result=SETUP_FAIL load_ca err=%s\n", last_error().c_str());
    return 2;
  }

  std::string notes;
  if (pq) {
    if (!SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519:P-256:P-384")) {
      notes += " groups_list_rejected(" + last_error() + ")";
    }
#ifdef SSL_SIGN_ML_DSA_44
    static const uint16_t kSigalgs[] = {
        SSL_SIGN_ML_DSA_44,           SSL_SIGN_ML_DSA_65,          SSL_SIGN_ML_DSA_87,
        SSL_SIGN_ECDSA_SECP256R1_SHA256, SSL_SIGN_RSA_PSS_RSAE_SHA256, SSL_SIGN_RSA_PKCS1_SHA256,
        SSL_SIGN_ECDSA_SECP384R1_SHA384, SSL_SIGN_RSA_PSS_RSAE_SHA384, SSL_SIGN_RSA_PKCS1_SHA384,
        SSL_SIGN_ECDSA_SECP521R1_SHA512, SSL_SIGN_RSA_PSS_RSAE_SHA512, SSL_SIGN_RSA_PKCS1_SHA512,
    };
    if (!SSL_CTX_set_verify_algorithm_prefs(ctx, kSigalgs, sizeof(kSigalgs) / sizeof(kSigalgs[0]))) {
      notes += " verify_prefs_rejected(" + last_error() + ")";
    } else {
      notes += " mldsa_verify_enabled";
    }
#else
    notes += " no_SSL_SIGN_ML_DSA_in_headers";
    // Still add P-521 so the P-521 scenario is comparable.
    static const uint16_t kSigalgs[] = {
        SSL_SIGN_ECDSA_SECP256R1_SHA256, SSL_SIGN_RSA_PSS_RSAE_SHA256, SSL_SIGN_RSA_PKCS1_SHA256,
        SSL_SIGN_ECDSA_SECP384R1_SHA384, SSL_SIGN_RSA_PSS_RSAE_SHA384, SSL_SIGN_RSA_PKCS1_SHA384,
        SSL_SIGN_ECDSA_SECP521R1_SHA512, SSL_SIGN_RSA_PSS_RSAE_SHA512, SSL_SIGN_RSA_PKCS1_SHA512,
    };
    SSL_CTX_set_verify_algorithm_prefs(ctx, kSigalgs, sizeof(kSigalgs) / sizeof(kSigalgs[0]));
#endif
  }

  int fd = connect_tcp(host, port);
  if (fd < 0) {
    printf("result=CONNECT_FAIL\n");
    return 2;
  }
  SSL *ssl = SSL_new(ctx);
  SSL_set_fd(ssl, fd);
  SSL_set_tlsext_host_name(ssl, host);
  SSL_set1_host(ssl, host);

  int rc = SSL_connect(ssl);
  if (rc == 1) {
    uint16_t sig = SSL_get_peer_signature_algorithm(ssl);
    const char *sig_name = SSL_get_signature_algorithm_name(sig, 1);
    printf("result=OK version=%s group=%s peer_sigalg=%s(0x%04x)%s\n", SSL_get_version(ssl),
           SSL_get_group_name(SSL_get_group_id(ssl)) ? SSL_get_group_name(SSL_get_group_id(ssl)) : "?",
           sig_name ? sig_name : "?", sig, notes.c_str());
  } else {
    long vr = SSL_get_verify_result(ssl);
    printf("result=FAIL verify=%ld(%s) err=%s%s\n", vr, X509_verify_cert_error_string(vr),
           last_error().c_str(), notes.c_str());
  }
  SSL_free(ssl);
  close(fd);
  SSL_CTX_free(ctx);
  return rc == 1 ? 0 : 1;
}

static int run_cert(const char *leaf_path, const char *ca_path) {
  FILE *f = fopen(leaf_path, "r");
  X509 *leaf = f ? PEM_read_X509(f, nullptr, nullptr, nullptr) : nullptr;
  if (f) fclose(f);
  if (!leaf) {
    printf("parse_leaf=FAIL err=%s\n", last_error().c_str());
    return 1;
  }
  EVP_PKEY *pkey = X509_get_pubkey(leaf);
  printf("parse_leaf=OK pubkey=%s", pkey ? "OK" : "FAIL");
  if (!pkey) printf("(%s)", last_error().c_str());
  EVP_PKEY_free(pkey);

  X509_STORE *store = X509_STORE_new();
  X509_STORE_load_locations(store, ca_path, nullptr);
  X509_STORE_CTX *sctx = X509_STORE_CTX_new();
  X509_STORE_CTX_init(sctx, store, leaf, nullptr);
  int ok = X509_verify_cert(sctx);
  int err = X509_STORE_CTX_get_error(sctx);
  printf(" chain_verify=%s(%d:%s)\n", ok == 1 ? "OK" : "FAIL", err, X509_verify_cert_error_string(err));
  X509_STORE_CTX_free(sctx);
  X509_STORE_free(store);
  X509_free(leaf);
  return ok == 1 ? 0 : 1;
}

int main(int argc, char **argv) {
  if (argc == 6 && strcmp(argv[1], "tls") == 0) {
    return run_tls(argv[2], argv[3], argv[4], strcmp(argv[5], "pq") == 0);
  }
  if (argc == 4 && strcmp(argv[1], "cert") == 0) {
    return run_cert(argv[2], argv[3]);
  }
  fprintf(stderr, "usage:\n  %s tls <host> <port> <ca.pem> <default|pq>\n  %s cert <leaf.pem> <ca.pem>\n",
          argv[0], argv[0]);
  return 2;
}
