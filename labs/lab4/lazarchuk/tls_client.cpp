// Лабораторная №4, вариант 5: клиент TLS 1.3 на libssl (OpenSSL 3).
// TLS и X.509 полностью выполняет OpenSSL; проверка сертификата всегда включена.
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#include <unistd.h>

#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <memory>
#include <string>

namespace {

struct Free {
    void operator()(SSL_CTX* p) const { SSL_CTX_free(p); }
    void operator()(SSL* p) const { SSL_free(p); }
    void operator()(X509* p) const { X509_free(p); }
};

struct Socket {
    int fd = -1;
    ~Socket() { if (fd >= 0) close(fd); }
};

// NSS Key Log: те же строки, что пишет curl при SSLKEYLOGFILE
void keylog(const SSL*, const char* line) {
    if (const char* path = std::getenv("SSLKEYLOGFILE"))
        std::ofstream(path, std::ios::app) << line << '\n';
}

const char* hs_name(int type) {
    switch (type) {
        case 1: return "ClientHello";
        case 2: return "ServerHello";
        case 4: return "NewSessionTicket";
        case 8: return "EncryptedExtensions";
        case 11: return "Certificate";
        case 13: return "CertificateRequest";
        case 15: return "CertificateVerify";
        case 20: return "Finished";
        default: return "?";
    }
}

// Трассировка сообщений рукопожатия (уже расшифрованных библиотекой)
void trace(int sent, int, int content_type, const void* buf, size_t len, SSL*, void*) {
    if (content_type != SSL3_RT_HANDSHAKE || len == 0) return;
    int type = static_cast<const unsigned char*>(buf)[0];
    std::printf("  %s %-20s type=%-2d len=%zu\n", sent ? "-->" : "<--", hs_name(type), type, len);
}

bool is_ip(const std::string& s) {
    unsigned char b[16];
    return inet_pton(AF_INET, s.c_str(), b) == 1 || inet_pton(AF_INET6, s.c_str(), b) == 1;
}

int tcp_connect(const std::string& host, const std::string& port) {
    addrinfo hints{}, *list = nullptr;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host.c_str(), port.c_str(), &hints, &list) != 0) return -1;
    int fd = -1;
    for (addrinfo* a = list; a; a = a->ai_next) {
        fd = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
        if (fd < 0) continue;
        if (connect(fd, a->ai_addr, a->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(list);
    return fd;
}

void print_peer(SSL* ssl) {
    std::printf("Версия:           %s\n", SSL_get_version(ssl));
    std::printf("Набор шифров:     %s\n", SSL_get_cipher_name(ssl));
    std::printf("Группа ECDHE:     %s\n", OBJ_nid2sn(static_cast<int>(SSL_get_negotiated_group(ssl))));

    int hash = 0, type = 0;
    SSL_get_peer_signature_nid(ssl, &hash);
    SSL_get_peer_signature_type_nid(ssl, &type);
    std::printf("CertificateVerify: %s + %s\n", OBJ_nid2sn(type), OBJ_nid2sn(hash));

    STACK_OF(X509)* chain = SSL_get_peer_cert_chain(ssl);
    std::printf("Прислано сертификатов: %d\n", sk_X509_num(chain));
    for (int i = 0; i < sk_X509_num(chain); ++i) {
        char name[256];
        X509_NAME_oneline(X509_get_subject_name(sk_X509_value(chain, i)), name, sizeof name);
        std::printf("  [%d] %s\n", i, name);
    }

    std::unique_ptr<X509, Free> leaf(SSL_get1_peer_certificate(ssl));
    if (!leaf) return;
    int idx = X509_get_ext_by_NID(leaf.get(), NID_subject_alt_name, -1);
    if (idx >= 0) {
        std::printf("SAN листа:        ");
        std::fflush(stdout);
        BIO* out = BIO_new_fp(stdout, BIO_NOCLOSE);
        X509V3_EXT_print(out, X509_get_ext(leaf.get(), idx), 0, 0);
        BIO_free(out);
        std::printf("\n");
    }
}

int fail(const char* what) {
    std::fflush(stdout);
    std::fprintf(stderr, "ОШИБКА: %s\n", what);
    ERR_print_errors_fp(stderr);
    return 1;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 4) {
        std::fprintf(stderr, "Использование: %s <хост> <порт> <root.crt>\n", argv[0]);
        return 2;
    }
    const std::string host = argv[1], port = argv[2], ca = argv[3];
    std::signal(SIGPIPE, SIG_IGN);

    std::unique_ptr<SSL_CTX, Free> ctx(SSL_CTX_new(TLS_client_method()));
    if (!ctx) return fail("SSL_CTX_new");

    // Параметры варианта 5
    if (!SSL_CTX_set_min_proto_version(ctx.get(), TLS1_3_VERSION) ||
        !SSL_CTX_set_max_proto_version(ctx.get(), TLS1_3_VERSION) ||
        !SSL_CTX_set_ciphersuites(ctx.get(), "TLS_AES_128_GCM_SHA256") ||
        !SSL_CTX_set1_groups_list(ctx.get(), "X25519"))
        return fail("настройка TLS");

    // Доверяем только своему корню; при ошибке проверки рукопожатие обрывается
    if (!SSL_CTX_load_verify_file(ctx.get(), ca.c_str())) return fail("не удалось загрузить корень");
    SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER, nullptr);
    SSL_CTX_set_keylog_callback(ctx.get(), keylog);

    Socket sock;
    sock.fd = tcp_connect(host, port);
    if (sock.fd < 0) return fail("нет TCP-соединения");

    std::unique_ptr<SSL, Free> ssl(SSL_new(ctx.get()));
    if (!ssl || !SSL_set_fd(ssl.get(), sock.fd)) return fail("SSL_new");
    SSL_set_msg_callback(ssl.get(), trace);

    // Проверка имени: только по SAN. Для IP сверяется iPAddress, SNI не шлётся (RFC 6066).
    if (is_ip(host)) {
        if (!X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl.get()), host.c_str()))
            return fail("set1_ip");
        std::printf("Проверяемый IP: %s (SNI не отправляется)\n", host.c_str());
    } else {
        SSL_set_hostflags(ssl.get(), X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);  // CN не учитывать
        if (!SSL_set1_host(ssl.get(), host.c_str()) ||
            !SSL_set_tlsext_host_name(ssl.get(), host.c_str()))
            return fail("set1_host/SNI");
        std::printf("Проверяемое имя и SNI: %s\n", host.c_str());
    }

    std::printf("Рукопожатие:\n");
    if (SSL_connect(ssl.get()) != 1) {
        long v = SSL_get_verify_result(ssl.get());
        if (v != X509_V_OK) {
            std::fflush(stdout);
            std::fprintf(stderr, "Проверка сертификата: %ld (%s)\n", v, X509_verify_cert_error_string(v));
        }
        return fail("рукопожатие прервано");
    }
    print_peer(ssl.get());

    const std::string req = "GET / HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n";
    if (SSL_write(ssl.get(), req.data(), static_cast<int>(req.size())) <= 0) return fail("SSL_write");
    std::string reply;
    char buf[4096];
    int n;
    while ((n = SSL_read(ssl.get(), buf, sizeof buf)) > 0) reply.append(buf, n);
    std::printf("Ответ сервера:\n%s\n", reply.substr(0, 400).c_str());
    SSL_shutdown(ssl.get());
    return reply.empty() ? 1 : 0;
}
