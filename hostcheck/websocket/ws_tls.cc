// WebSocket TLS replica: does the SDK's WebSocket path check the server hostname?
//
//   ws_tls <connect-ip> <port> <host> <work-dir>
//
// Links the SDK's shipped static libraries (emclient-android hyphenatechatsdk/libs/<abi>/:
// libwebsockets.a 4.3.6, libssl.a / libcrypto.a (BoringSSL), libevent*.a) and the SDK's embedded CA
// bundle (emclient-linux src/emembeddedcacerts.cpp), so the TLS code under test is the SDK binary.
//
// connect() below mirrors emclient-linux src/emwebsocketchattransport.cpp
// EMWebSocketChatTransport::connect (tag SDK_5.2.1):
//   - same lws_context_creation_info (LIBEVENT foreign loop, DO_SSL_GLOBAL_INIT,
//     client_ssl_ca_filepath = embedded CA bundle written to <work-dir>/chat_ws_cacert.pem)
//   - same lws_client_connect_info: address = <connect-ip>, host = <host> (the SDK passes
//     host.getAddress(), i.e. the DNS-config IP if present, otherwise the domain),
//     ssl_connection = LCCSCF_USE_SSL
//   - same callback behaviour for LWS_CALLBACK_OPENSSL_PERFORM_SERVER_CERT_VERIFICATION (log, return 0)
// Differences: path "/" instead of the msync path, no handshake headers, no permessage-deflate
// extension (the SDK defines it but does not pass it to lws either), log level reduced.
//
// Result line: "tls=ok" when the TLS handshake (incl. certificate checks) passed — the server then
// answers the WebSocket upgrade with some HTTP status — or "tls=fail <reason>".
#include <libwebsockets.h>
#include <event2/event.h>

#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>

#include "emembeddedcacerts.hpp"

static std::string g_result = "no result";
static bool g_done = false;

static int websocket_cb(struct lws *wsi, enum lws_callback_reasons reason, void *user, void *in, size_t len) {
  switch (reason) {
    case LWS_CALLBACK_OPENSSL_PERFORM_SERVER_CERT_VERIFICATION:
      // SDK: log "[Chat Websocket] perform server cert verification" and break -> return 0
      fprintf(stderr, "perform server cert verification (preverify_ok=%u)\n", (unsigned)len);
      break;
    case LWS_CALLBACK_ESTABLISHED_CLIENT_HTTP:
      g_result = "tls=ok http_status=" + std::to_string(lws_http_client_http_response(wsi));
      break;
    case LWS_CALLBACK_CLIENT_ESTABLISHED:
      g_result = "tls=ok websocket=established";
      g_done = true;
      break;
    case LWS_CALLBACK_CLIENT_CONNECTION_ERROR: {
      std::string why = in ? std::string((const char *)in, len ? len : strlen((const char *)in)) : "";
      // lws reports TLS failures with an "ssl"/"tls"/"certificate" message; anything after a
      // completed TLS handshake (e.g. bad HTTP status on upgrade) was recorded above.
      if (g_result.rfind("tls=ok", 0) != 0) g_result = "tls=fail " + why;
      else g_result += " (then: " + why + ")";
      g_done = true;
      break;
    }
    case LWS_CALLBACK_CLIENT_CLOSED:
      g_done = true;
      break;
    default:
      break;
  }
  return 0;
}

int main(int argc, char **argv) {
  if (argc != 5) {
    fprintf(stderr, "usage: %s <connect-ip> <port> <host> <work-dir>\n", argv[0]);
    return 2;
  }
  std::string ip = argv[1], host = argv[3], certPath = std::string(argv[4]) + "/chat_ws_cacert.pem";
  int port = atoi(argv[2]);

  static struct lws_protocols protocols[] = {
      {"example-protocol", websocket_cb, sizeof(void *), 8192},
      {NULL, NULL, 0, 0}};
  lws_set_log_level(LLL_ERR | LLL_WARN, NULL);

  struct event_base *base = event_base_new();

  struct lws_context_creation_info info;
  memset(&info, 0, sizeof(info));
  info.port = CONTEXT_PORT_NO_LISTEN;
  info.protocols = protocols;
  info.options = LWS_SERVER_OPTION_LIBEVENT;
  info.timeout_secs = 10;
  info.options |= LWS_SERVER_OPTION_DO_SSL_GLOBAL_INIT;
  {
    std::ofstream os(certPath);
    os << easemob::EmbeddedCACerts::get_ca_bundle();
  }
  info.client_ssl_ca_filepath = certPath.c_str();
  void *loops[] = {base};
  info.foreign_loops = loops;

  struct lws_context *ctx = lws_create_context(&info);
  if (!ctx) {
    printf("lws_create_context failed\n");
    return 1;
  }

  struct lws_client_connect_info ccinfo;
  memset(&ccinfo, 0, sizeof(ccinfo));
  ccinfo.context = ctx;
  ccinfo.address = ip.c_str();
  ccinfo.port = port;
  ccinfo.path = "/";
  ccinfo.host = host.c_str();
  ccinfo.protocol = protocols[0].name;
  ccinfo.ssl_connection = LCCSCF_USE_SSL;
  if (!lws_client_connect_via_info(&ccinfo)) {
    printf("lws_client_connect_via_info failed\n");
    return 1;
  }

  for (int i = 0; i < 150 && !g_done; i++) {  // up to ~15 s
    struct timeval tv = {0, 100000};
    event_base_loopexit(base, &tv);
    event_base_dispatch(base);
  }
  printf("connect=%s:%d host=%s -> %s\n", ip.c_str(), port, host.c_str(), g_result.c_str());
  lws_context_destroy(ctx);
  return 0;
}
