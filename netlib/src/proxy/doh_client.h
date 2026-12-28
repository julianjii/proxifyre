#pragma once

// Minimal RFC 8484 DNS-over-HTTPS (DoH) client routed through the selected SOCKS5 proxy.
// Reuses schannel_tls_stream for both the optional outer SOCKS5 TLS transport and the inner
// end-to-end TLS session to the DoH server, so no extra dependencies are introduced.

#include <algorithm>
#include <array>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "../net/ip_endpoint.h"
#include "dns_routing_policy.h"
#include "schannel_tls_stream.h"
#include "socks5_common.h"

namespace proxy
{
    class doh_client
    {
    public:
        static constexpr DWORD default_timeout_ms = 5000;
        static constexpr std::size_t max_http_response_bytes = 256 * 1024;

        doh_client(
            net::ip_endpoint<net::ip_address_v4> upstream,
            std::optional<std::pair<std::string, std::string>> credentials,
            socks5_upstream_options upstream_options,
            dns_server_spec spec,
            const DWORD timeout_ms = default_timeout_ms)
            : upstream_(upstream),
              credentials_(std::move(credentials)),
              upstream_options_(std::move(upstream_options)),
              spec_(std::move(spec)),
              timeout_ms_(timeout_ms > 0 ? timeout_ms : default_timeout_ms)
        {
        }

        [[nodiscard]] const dns_server_spec& spec() const noexcept { return spec_; }

        /**
         * @brief Sends a single DNS query wire message over HTTPS POST (application/dns-message)
         *        through the configured SOCKS5 proxy to the DoH endpoint.
         */
        [[nodiscard]] bool resolve(
            const uint8_t* const query,
            const std::size_t query_size,
            std::vector<uint8_t>& response_out,
            std::string& error_out) const
        {
            response_out.clear();
            error_out.clear();

            if (query == nullptr || query_size < dns_header_size)
            {
                error_out = "DNS query is too short.";
                return false;
            }

            if (spec_.type != dns_server_type::doh || spec_.host.empty())
            {
                error_out = "DoH endpoint is not configured.";
                return false;
            }

            const SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            if (sock == INVALID_SOCKET)
            {
                error_out = "Failed to create socket for DoH connection.";
                return false;
            }

            struct socket_guard
            {
                SOCKET s;
                ~socket_guard() { if (s != INVALID_SOCKET) closesocket(s); }
            } guard{ sock };

            DWORD timeout = timeout_ms_;
            setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
            setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));

            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_addr = upstream_.ip;
            addr.sin_port = htons(upstream_.port);

            if (connect(sock, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR)
            {
                error_out = "Failed to connect to SOCKS5 proxy for DoH (" + std::to_string(WSAGetLastError()) + ").";
                return false;
            }

            // Optional outer TLS to the SOCKS5 server (socks5Transport = TLS). Everything after
            // the SOCKS5 handshake -- including the inner DoH TLS stream -- must travel inside it.
            std::unique_ptr<schannel_tls_stream> proxy_tls;
            if (upstream_options_.transport == socks5_transport::tls)
            {
                proxy_tls = std::make_unique<schannel_tls_stream>(sock, upstream_options_.tls);
                if (!proxy_tls->handshake())
                {
                    error_out = "SOCKS5 upstream TLS handshake failed: " + proxy_tls->last_error();
                    return false;
                }
            }

            // SOCKS5 session byte stream (inside proxy_tls when TLS transport is used).
            const auto layer_send = [&](const void* data, const std::size_t len) -> bool
            {
                if (proxy_tls)
                    return len <= static_cast<std::size_t>(INT32_MAX) && proxy_tls->send_all(data, static_cast<int>(len));
                return send_all(sock, data, len);
            };

            const auto layer_recv_exact = [&](void* dest, const std::size_t len) -> bool
            {
                if (proxy_tls)
                    return len <= static_cast<std::size_t>(INT32_MAX) && proxy_tls->recv_exact(dest, static_cast<int>(len));
                return recv_exact(sock, dest, len);
            };

            if (!perform_socks5_connect(layer_send, layer_recv_exact, error_out))
                return false;

            // Reads raw inner-TLS ciphertext from the tunnel (decrypted from proxy_tls when
            // present), preserving decrypted bytes left over from a previous read.
            std::vector<char> tunnel_pending;
            std::size_t tunnel_pos = 0;
            const auto tunnel_recv = [&](char* dest, const int max_bytes) -> int
            {
                if (max_bytes <= 0)
                    return 0;

                if (!proxy_tls)
                {
                    const int r = recv(sock, dest, max_bytes, 0);
                    return r > 0 ? r : (r == 0 ? 0 : -1);
                }

                while (tunnel_pos >= tunnel_pending.size())
                {
                    tunnel_pending.clear();
                    tunnel_pos = 0;

                    // First drain plaintext already buffered inside proxy_tls (e.g. read-ahead
                    // beyond the SOCKS5 CONNECT reply).
                    std::vector<char> plain;
                    const auto drain_status = proxy_tls->decrypt_available(nullptr, 0, plain);
                    if (drain_status == schannel_tls_stream::decrypt_status::failed)
                        return -1;
                    if (!plain.empty())
                    {
                        tunnel_pending = std::move(plain);
                        break;
                    }
                    if (drain_status == schannel_tls_stream::decrypt_status::closed)
                        return 0;

                    std::array<char, 16384> encrypted{};
                    const int r = recv(sock, encrypted.data(), static_cast<int>(encrypted.size()), 0);
                    if (r <= 0)
                        return r == 0 ? 0 : -1;

                    const auto feed_status = proxy_tls->decrypt_available(
                        encrypted.data(), static_cast<std::size_t>(r), plain);
                    if (feed_status == schannel_tls_stream::decrypt_status::failed)
                        return -1;
                    if (!plain.empty())
                    {
                        tunnel_pending = std::move(plain);
                        break;
                    }
                    if (feed_status == schannel_tls_stream::decrypt_status::closed)
                        return 0;
                }

                const auto available = tunnel_pending.size() - tunnel_pos;
                const auto count = std::min(static_cast<std::size_t>(max_bytes), available);
                std::memcpy(dest, tunnel_pending.data() + tunnel_pos, count);
                tunnel_pos += count;
                return static_cast<int>(count);
            };

            // TLS handshake end-to-end with the DoH server through the SOCKS5 tunnel. When the
            // SOCKS5 proxy itself uses TLS, doh_transport routes this inner TLS through proxy_tls.
            socks5_tls_options doh_tls_options;
            doh_tls_options.server_name = spec_.host;
            doh_tls_options.allow_invalid_certificate = false;

            schannel_tls_stream::transport_io doh_transport;
            doh_transport.receive = [&tunnel_recv](char* dest, const int max_bytes) -> int
            {
                return tunnel_recv(dest, max_bytes);
            };
            doh_transport.send = [&](const char* data, const int len) -> bool
            {
                if (proxy_tls)
                    return proxy_tls->send_all(data, len);
                return send_all(sock, data, static_cast<std::size_t>(len));
            };

            schannel_tls_stream doh_tls(sock, std::move(doh_tls_options), std::move(doh_transport));
            if (!doh_tls.handshake())
            {
                error_out = "DoH TLS handshake failed: " + doh_tls.last_error();
                return false;
            }

            // Build HTTP/1.1 POST request (RFC 8484).
            const std::string request = build_http_request(spec_, query, query_size);
            if (!exchange_http(doh_tls, request, tunnel_recv, response_out, error_out))
                return false;

            // RFC 8484 section 4.1.2: a DNS response must match the query's ID and have QR=1.
            if ((response_out[2] & 0x80) == 0 || response_out[0] != query[0] || response_out[1] != query[1])
            {
                error_out = "DoH response is not a DNS answer matching the query ID.";
                response_out.clear();
                return false;
            }

            return true;
        }

    private:
        net::ip_endpoint<net::ip_address_v4> upstream_;
        std::optional<std::pair<std::string, std::string>> credentials_;
        socks5_upstream_options upstream_options_;
        dns_server_spec spec_;
        DWORD timeout_ms_;

        static std::string build_http_request(const dns_server_spec& spec, const uint8_t* const query,
            const std::size_t query_size)
        {
            const std::string host_name = spec.bracketed ? "[" + spec.host + "]" : spec.host;
            const std::string host_header = spec.port == 443
                ? host_name
                : host_name + ":" + std::to_string(spec.port);

            std::string request;
            request.reserve(256 + query_size);
            request += "POST " + (spec.path.empty() ? std::string{ "/dns-query" } : spec.path) + " HTTP/1.1\r\n";
            request += "Host: " + host_header + "\r\n";
            request += "Accept: application/dns-message\r\n";
            request += "Content-Type: application/dns-message\r\n";
            request += "Content-Length: " + std::to_string(query_size) + "\r\n";
            request += "Connection: close\r\n\r\n";
            request.append(reinterpret_cast<const char*>(query), query_size);
            return request;
        }

        /// Sends one HTTP/DNS request over an established TLS stream and reads the DNS answer.
        bool exchange_http(schannel_tls_stream& tls, const std::string& request,
            const std::function<int(char*, int)>& read_ciphertext,
            std::vector<uint8_t>& response_out, std::string& error_out) const
        {
            if (request.size() > static_cast<std::size_t>(INT32_MAX) ||
                !tls.send_all(request.data(), static_cast<int>(request.size())))
            {
                error_out = "Failed to send DoH HTTP request: " + tls.last_error();
                return false;
            }

            const ULONGLONG deadline = GetTickCount64() + timeout_ms_;
            std::string raw_http;
            raw_http.reserve(4096);
            std::array<char, 4096> recv_buf{};

            std::size_t header_end = std::string::npos;
            bool is_chunked = false;
            std::optional<std::size_t> content_length;
            bool headers_parsed = false;

            const auto response_complete = [&]() -> bool
            {
                if (!headers_parsed)
                {
                    header_end = raw_http.find("\r\n\r\n");
                    if (header_end == std::string::npos)
                        return false;

                    const std::string_view headers(raw_http.data(), header_end);
                    const auto lower_headers = to_lower(headers);
                    if (const auto transfer_encoding = header_value(lower_headers, "transfer-encoding"))
                        is_chunked = transfer_encoding->find("chunked") != std::string_view::npos;
                    if (!is_chunked)
                    {
                        if (const auto cl = header_value(lower_headers, "content-length"))
                        {
                            std::size_t parsed_length = 0;
                            if (parse_content_length(*cl, parsed_length))
                                content_length = parsed_length;
                        }
                    }
                    headers_parsed = true;
                }

                const std::string_view body(raw_http.data() + header_end + 4, raw_http.size() - header_end - 4);
                if (is_chunked)
                    return chunked_body_complete(body);
                if (content_length)
                    return body.size() >= *content_length;
                return false;
            };

            while (raw_http.size() < max_http_response_bytes && !response_complete())
            {
                if (GetTickCount64() >= deadline)
                {
                    error_out = "Timed out waiting for DoH HTTP response.";
                    return false;
                }

                const int r = read_ciphertext(recv_buf.data(), static_cast<int>(recv_buf.size()));
                if (r <= 0)
                    break;

                std::vector<char> plain;
                const auto status = tls.decrypt_available(recv_buf.data(), static_cast<std::size_t>(r), plain);
                if (!plain.empty())
                    raw_http.append(plain.data(), plain.size());

                if (status == schannel_tls_stream::decrypt_status::closed)
                    break;
                if (status == schannel_tls_stream::decrypt_status::failed)
                {
                    if (raw_http.empty())
                    {
                        error_out = "DoH TLS decrypt failed: " + tls.last_error();
                        return false;
                    }
                    break;
                }
            }

            return parse_http_response(raw_http, response_out, error_out);
        }

        static bool send_all(const SOCKET sock, const void* const data, const std::size_t len) noexcept
        {
            const auto* ptr = static_cast<const char*>(data);
            std::size_t sent = 0;
            while (sent < len)
            {
                const auto n = send(sock, ptr + sent, static_cast<int>(len - sent), 0);
                if (n <= 0)
                    return false;
                sent += static_cast<std::size_t>(n);
            }
            return true;
        }

        static bool recv_exact(const SOCKET sock, void* const dest, const std::size_t len) noexcept
        {
            auto* ptr = static_cast<char*>(dest);
            std::size_t got = 0;
            while (got < len)
            {
                const auto n = recv(sock, ptr + got, static_cast<int>(len - got), 0);
                if (n <= 0)
                    return false;
                got += static_cast<std::size_t>(n);
            }
            return true;
        }

        template <typename SendFn, typename RecvExactFn>
        bool perform_socks5_connect(SendFn&& send_fn, RecvExactFn&& recv_exact_fn, std::string& error_out) const
        {
            const bool has_auth = credentials_ && (!credentials_->first.empty() || !credentials_->second.empty());
            std::vector<uint8_t> greeting;
            greeting.push_back(0x05);
            if (has_auth)
            {
                greeting.push_back(0x02);
                greeting.push_back(0x00);
                greeting.push_back(0x02);
            }
            else
            {
                greeting.push_back(0x01);
                greeting.push_back(0x00);
            }

            if (!send_fn(greeting.data(), greeting.size()))
            {
                error_out = "Failed to send SOCKS5 greeting.";
                return false;
            }

            uint8_t method_reply[2]{};
            if (!recv_exact_fn(method_reply, 2) || method_reply[0] != 0x05)
            {
                error_out = "Invalid SOCKS5 greeting reply.";
                return false;
            }

            if (method_reply[1] == 0x02)
            {
                if (!has_auth || credentials_->first.size() > 255 || credentials_->second.size() > 255)
                {
                    error_out = "SOCKS5 proxy requires valid credentials.";
                    return false;
                }
                std::vector<uint8_t> auth;
                auth.push_back(0x01);
                auth.push_back(static_cast<uint8_t>(credentials_->first.size()));
                auth.insert(auth.end(), credentials_->first.begin(), credentials_->first.end());
                auth.push_back(static_cast<uint8_t>(credentials_->second.size()));
                auth.insert(auth.end(), credentials_->second.begin(), credentials_->second.end());
                if (!send_fn(auth.data(), auth.size()))
                {
                    error_out = "Failed to send SOCKS5 auth.";
                    return false;
                }
                uint8_t auth_reply[2]{};
                if (!recv_exact_fn(auth_reply, 2) || auth_reply[1] != 0x00)
                {
                    error_out = "SOCKS5 authentication rejected.";
                    return false;
                }
            }
            else if (method_reply[1] != 0x00)
            {
                error_out = "SOCKS5 proxy rejected authentication methods.";
                return false;
            }

            // SOCKS5 CONNECT request to (spec_.host, spec_.port)
            std::vector<uint8_t> req;
            req.push_back(0x05); // VER
            req.push_back(0x01); // CMD = CONNECT
            req.push_back(0x00); // RSV

            in_addr ipv4{};
            in6_addr ipv6{};
            if (inet_pton(AF_INET, spec_.host.c_str(), &ipv4) == 1)
            {
                req.push_back(0x01);
                const auto* b = reinterpret_cast<const uint8_t*>(&ipv4);
                req.insert(req.end(), b, b + 4);
            }
            else if (inet_pton(AF_INET6, spec_.host.c_str(), &ipv6) == 1)
            {
                req.push_back(0x04);
                const auto* b = reinterpret_cast<const uint8_t*>(&ipv6);
                req.insert(req.end(), b, b + 16);
            }
            else
            {
                if (spec_.host.size() > 255)
                {
                    error_out = "DoH hostname is too long for SOCKS5.";
                    return false;
                }
                req.push_back(0x03);
                req.push_back(static_cast<uint8_t>(spec_.host.size()));
                req.insert(req.end(), spec_.host.begin(), spec_.host.end());
            }

            req.push_back(static_cast<uint8_t>((spec_.port >> 8) & 0xff));
            req.push_back(static_cast<uint8_t>(spec_.port & 0xff));

            if (!send_fn(req.data(), req.size()))
            {
                error_out = "Failed to send SOCKS5 CONNECT request.";
                return false;
            }

            uint8_t reply_hdr[4]{};
            if (!recv_exact_fn(reply_hdr, 4) || reply_hdr[0] != 0x05 || reply_hdr[1] != 0x00)
            {
                error_out = "SOCKS5 CONNECT to DoH server failed.";
                return false;
            }

            std::size_t skip_len = 0;
            if (reply_hdr[3] == 0x01)
                skip_len = 4 + 2;
            else if (reply_hdr[3] == 0x04)
                skip_len = 16 + 2;
            else if (reply_hdr[3] == 0x03)
            {
                uint8_t domain_len = 0;
                if (!recv_exact_fn(&domain_len, 1))
                {
                    error_out = "SOCKS5 CONNECT bound domain length read failed.";
                    return false;
                }
                skip_len = static_cast<std::size_t>(domain_len) + 2;
            }
            else
            {
                error_out = "SOCKS5 CONNECT returned invalid address type.";
                return false;
            }

            std::vector<uint8_t> discard(skip_len);
            if (!recv_exact_fn(discard.data(), skip_len))
            {
                error_out = "SOCKS5 CONNECT reply truncated.";
                return false;
            }

            return true;
        }

        static std::string to_lower(std::string_view sv)
        {
            std::string out(sv);
            std::transform(out.begin(), out.end(), out.begin(),
                [](const unsigned char c) { return static_cast<char>(std::tolower(c)); });
            return out;
        }

        static std::string_view trim_horizontal(std::string_view value) noexcept
        {
            while (!value.empty() && (value.front() == ' ' || value.front() == '\t'))
                value.remove_prefix(1);
            while (!value.empty() && (value.back() == ' ' || value.back() == '\t'))
                value.remove_suffix(1);
            return value;
        }

        /// First value of a header field in already-lowercased headers (skips the status line).
        static std::optional<std::string_view> header_value(std::string_view lower_headers, const std::string_view name) noexcept
        {
            std::size_t pos = lower_headers.find("\r\n");
            if (pos == std::string_view::npos)
                return std::nullopt;
            pos += 2;

            while (pos < lower_headers.size())
            {
                const auto end = lower_headers.find("\r\n", pos);
                const auto line = lower_headers.substr(pos,
                    end == std::string_view::npos ? std::string_view::npos : end - pos);
                if (line.size() > name.size() && line.compare(0, name.size(), name) == 0 && line[name.size()] == ':')
                    return trim_horizontal(line.substr(name.size() + 1));

                if (end == std::string_view::npos)
                    break;
                pos = end + 2;
            }
            return std::nullopt;
        }

        static bool parse_content_length(const std::string_view text, std::size_t& value) noexcept
        {
            const auto trimmed = trim_horizontal(text);
            if (trimmed.empty() || trimmed.size() > 9)
                return false;

            std::size_t result = 0;
            for (const char c : trimmed)
            {
                if (c < '0' || c > '9')
                    return false;
                result = result * 10 + static_cast<std::size_t>(c - '0');
            }
            if (result > max_http_response_bytes)
                return false;
            value = result;
            return true;
        }

        static bool parse_hex_size(const std::string_view text, std::size_t& value) noexcept
        {
            auto trimmed = trim_horizontal(text);
            const auto semi = trimmed.find(';');
            if (semi != std::string_view::npos)
                trimmed = trim_horizontal(trimmed.substr(0, semi));
            if (trimmed.empty() || trimmed.size() > 8)
                return false;

            std::size_t result = 0;
            for (const char c : trimmed)
            {
                std::size_t digit = 0;
                if (c >= '0' && c <= '9')
                    digit = static_cast<std::size_t>(c - '0');
                else if (c >= 'a' && c <= 'f')
                    digit = static_cast<std::size_t>(c - 'a' + 10);
                else if (c >= 'A' && c <= 'F')
                    digit = static_cast<std::size_t>(c - 'A' + 10);
                else
                    return false;
                result = (result << 4) | digit;
            }
            if (result > max_http_response_bytes)
                return false;
            value = result;
            return true;
        }

        static bool decode_chunked_body(const std::string_view encoded, std::vector<uint8_t>& out)
        {
            out.clear();
            std::size_t pos = 0;
            while (pos < encoded.size())
            {
                const auto line_end = encoded.find("\r\n", pos);
                if (line_end == std::string_view::npos)
                    return false;

                std::size_t chunk_size = 0;
                if (!parse_hex_size(encoded.substr(pos, line_end - pos), chunk_size))
                    return false;

                pos = line_end + 2;
                if (chunk_size == 0)
                    return true; // Terminal chunk: all body bytes are already in out.
                if (chunk_size > encoded.size() - pos)
                    return false;

                out.insert(out.end(),
                    reinterpret_cast<const uint8_t*>(encoded.data() + pos),
                    reinterpret_cast<const uint8_t*>(encoded.data() + pos + chunk_size));
                pos += chunk_size;
                if (encoded.size() - pos < 2 || encoded[pos] != '\r' || encoded[pos + 1] != '\n')
                    return false;
                pos += 2;
            }
            return false;
        }

        /// Scans chunk framing without copying or allocating payload bytes.
        static bool chunked_body_complete(const std::string_view encoded) noexcept
        {
            std::size_t pos = 0;
            while (pos < encoded.size())
            {
                const auto line_end = encoded.find("\r\n", pos);
                if (line_end == std::string_view::npos)
                    return false;

                std::size_t chunk_size = 0;
                if (!parse_hex_size(encoded.substr(pos, line_end - pos), chunk_size))
                    return false;

                pos = line_end + 2;
                if (chunk_size == 0)
                    return true;
                if (chunk_size > encoded.size() - pos)
                    return false;

                pos += chunk_size;
                if (encoded.size() - pos < 2 || encoded[pos] != '\r' || encoded[pos + 1] != '\n')
                    return false;
                pos += 2;
            }
            return false;
        }

        static bool parse_http_response(const std::string& raw, std::vector<uint8_t>& body_out, std::string& error_out)
        {
            const auto header_end = raw.find("\r\n\r\n");
            if (header_end == std::string::npos)
            {
                error_out = "Incomplete DoH HTTP response.";
                return false;
            }

            const std::string_view headers(raw.data(), header_end);
            const auto status_end = headers.find("\r\n");
            const auto status_line = headers.substr(0, status_end);

            bool ok_status = false;
            const auto first_space = status_line.find(' ');
            if (first_space != std::string_view::npos)
            {
                auto code = status_line.substr(first_space + 1);
                while (!code.empty() && code.front() == ' ')
                    code.remove_prefix(1);
                const auto second_space = code.find(' ');
                code = code.substr(0, second_space);
                ok_status = code == "200";
            }
            if (!ok_status)
            {
                error_out = "DoH server returned non-200 status: " + std::string{ status_line };
                return false;
            }

            const auto lower_headers = to_lower(headers);
            const auto transfer_encoding = header_value(lower_headers, "transfer-encoding");
            const bool is_chunked = transfer_encoding && transfer_encoding->find("chunked") != std::string_view::npos;

            const std::string_view body(raw.data() + header_end + 4, raw.size() - header_end - 4);
            if (is_chunked)
            {
                if (!decode_chunked_body(body, body_out))
                {
                    error_out = "Failed to decode chunked DoH response.";
                    return false;
                }
            }
            else
            {
                std::size_t content_length = body.size();
                if (const auto value = header_value(lower_headers, "content-length"))
                {
                    if (!parse_content_length(*value, content_length))
                    {
                        error_out = "Invalid Content-Length in DoH HTTP response.";
                        return false;
                    }
                    if (body.size() < content_length)
                    {
                        error_out = "Incomplete DoH HTTP response body.";
                        return false;
                    }
                }
                body_out.assign(
                    reinterpret_cast<const uint8_t*>(body.data()),
                    reinterpret_cast<const uint8_t*>(body.data() + content_length));
            }

            if (body_out.size() < dns_header_size)
            {
                error_out = "DoH response body is too short to be a DNS message.";
                body_out.clear();
                return false;
            }

            return true;
        }
    };
}
