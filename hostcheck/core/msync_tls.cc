// msync TLS replica: does the SDK's core TLS path check the server hostname?
//
//   msync_tls <ip> <port> <out-dir> <accept|reject>
//
// sslConnect() and verify_callback() below are copied from
// emclient-linux protocol/emconnectiontcpbase.cpp (tag SDK_5.2.1). Only these changes:
//   - m_logInstance logging -> fprintf
//   - connectBase->verifyServerCert(certschain) -> platform_verify(certschain), a stand-in for
//     the platform callback (iOS EMConnectionListener::onVerifyServerCert / Android
//     EMClient.verifyServerCert). It writes the exact chain the platform would receive to
//     <out-dir> and returns the fixed decision given on the command line.
//   - the ANDROID branch is selected at run time (both formats are dumped) instead of #if.
//   - the non-blocking handshake loop (mSem->wait) is replaced by a blocking socket.
//
// What this shows: whether anything in core, other than the platform callback, looks at the
// server's name. If "accept" lets a handshake with an unrelated server succeed and "reject"
// makes it fail, the platform callback is the only gate.
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

static std::string g_out;
static bool g_accept;

static void write_file(const std::string &path, const std::string &data) {
  FILE *f = fopen(path.c_str(), "wb");
  fwrite(data.data(), 1, data.size(), f);
  fclose(f);
}

// Stand-in for the platform callback.
static bool platform_verify(const std::vector<std::string> &der, const std::vector<std::string> &pem) {
  for (size_t i = 0; i < der.size(); i++) write_file(g_out + "/chain-" + std::to_string(i) + ".der", der[i]);
  for (size_t i = 0; i < pem.size(); i++) write_file(g_out + "/chain-" + std::to_string(i) + ".pem", pem[i]);
  fprintf(stderr, "platform callback received %zu certs (DER, iOS format) / %zu certs (PEM, Android format) -> returning %s\n",
          der.size(), pem.size(), g_accept ? "true" : "false");
  return g_accept;
}

// ---- copied from ConnectionTCPBase::verify_callback ----
static int verify_callback(X509_STORE_CTX *x509_ctx, void *arg) {
  (void)arg;
  if (X509_STORE_CTX_get_error(x509_ctx) != X509_V_OK) {
    fprintf(stderr, "X509_STORE_CTX error. error code: %d\n", X509_STORE_CTX_get_error(x509_ctx));
    return 0;
  }
  std::vector<std::string> certschain;      // iOS branch (DER)
  std::vector<std::string> certschain_pem;  // ANDROID branch (PEM)
  X509_verify_cert(x509_ctx);
  if (X509_STORE_CTX_get0_untrusted(x509_ctx) == nullptr) {
    // not found untrusted certchain
    fprintf(stderr, "untrusted chain is null -> callback returns 1 without asking the platform\n");
    return 1;
  }
  STACK_OF(X509) *stack = X509_STORE_CTX_get_chain(x509_ctx);
  if (stack == NULL) {
    fprintf(stderr, "not found validated chain pointer .\n");
    return 0;
  }
  // get untrusted cert num
  _STACK *tmp = (_STACK *)X509_STORE_CTX_get0_untrusted(x509_ctx);
  for (int i = 0; i < (int)sk_num(tmp); i++) {
    {  // ANDROID branch
      BIO *bio = BIO_new(BIO_s_mem());
      if (!bio || !PEM_write_bio_X509(bio, sk_X509_value(stack, i))) {
        fprintf(stderr, "write certificate to BIO fail.\n");
      }
      size_t keylen = BIO_pending(bio);
      std::unique_ptr<char[]> data(new char[keylen]);
      int len = BIO_read(bio, data.get(), (int)keylen);
      if (len <= 0) {
        fprintf(stderr, "read data from bio fail .\n");
      }
      certschain_pem.push_back(std::string(data.get(), len));
      OPENSSL_free(bio);
    }
    unsigned char *certout = nullptr;
    // cert encode DER
    int certsize = i2d_X509(sk_X509_value(stack, i), &certout);
    if (certsize > 0) {
      certschain.push_back(std::string((const char *)certout, certsize));
      OPENSSL_free(certout);
    }
  }
  return platform_verify(certschain, certschain_pem) ? 1 : 0;
}

// ---- copied from ConnectionTCPBase::sslConnect (TLS setup part) ----
static int sslConnect(int fd) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
  SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
  SSL_CTX_set_cert_verify_callback(ctx, verify_callback, nullptr);  // verify server cert callback
  SSL *tls = SSL_new(ctx);
  SSL_set_connect_state(tls);
  SSL_set_fd(tls, fd);
  int handshakeErrorCode = SSL_do_handshake(tls);
  if (handshakeErrorCode == 1 && SSL_get_error(tls, handshakeErrorCode) == SSL_ERROR_NONE) {
    printf("handshake=success version=%s\n", SSL_get_version(tls));
    return 1;
  }
  char errbuf[256];
  ERR_error_string_n(ERR_get_error(), errbuf, sizeof(errbuf));
  printf("handshake=fail %s\n", errbuf);
  return -1;
}

int main(int argc, char **argv) {
  if (argc != 5) {
    fprintf(stderr, "usage: %s <ip> <port> <out-dir> <accept|reject>\n", argv[0]);
    return 2;
  }
  g_out = argv[3];
  g_accept = strcmp(argv[4], "accept") == 0;
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  sockaddr_in sa{};
  sa.sin_family = AF_INET;
  sa.sin_port = htons(atoi(argv[2]));
  inet_pton(AF_INET, argv[1], &sa.sin_addr);
  if (connect(fd, (sockaddr *)&sa, sizeof(sa)) != 0) {
    perror("connect");
    return 1;
  }
  return sslConnect(fd) == 1 ? 0 : 1;
}
