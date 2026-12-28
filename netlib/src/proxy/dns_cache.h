#pragma once

// Thread-safe in-memory DNS response cache (RFC 1035 wire format).
//
// Used by socks5_dns_udp_relay for both plain DNS and DoH queries so repeated lookups
// from selected processes are served locally while respecting record TTLs.
// Deliberately header-only and free of Windows/driver types so it can be unit tested anywhere.

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace proxy
{
    class dns_cache
    {
    public:
        static constexpr std::size_t default_max_entries = 2048;
        static constexpr uint32_t default_min_ttl_seconds = 1;
        static constexpr uint32_t default_max_ttl_seconds = 3600;
        static constexpr uint32_t default_negative_ttl_seconds = 60;

        explicit dns_cache(
            const std::size_t max_entries = default_max_entries,
            const uint32_t min_ttl_seconds = default_min_ttl_seconds,
            const uint32_t max_ttl_seconds = default_max_ttl_seconds) noexcept
            : max_entries_(max_entries > 0 ? max_entries : default_max_entries),
              min_ttl_seconds_(min_ttl_seconds),
              max_ttl_seconds_(std::max(min_ttl_seconds, max_ttl_seconds))
        {
        }

        /**
         * @brief Looks up a cached DNS response for a raw DNS query message.
         * @param query Raw DNS query payload (starting at the 12-byte DNS header).
         * @param query_size Length of @p query in bytes.
         * @param response_out Receives the cached DNS response with the query's transaction ID
         *        and TTLs adjusted for elapsed time.
         * @return true on a valid cache hit, false on miss or uncacheable query.
         */
        [[nodiscard]] bool lookup(const uint8_t* const query, const std::size_t query_size,
            std::vector<uint8_t>& response_out) const
        {
            const auto key = parse_cache_key(query, query_size);
            if (!key)
                return false;

            const auto now = std::chrono::steady_clock::now();
            std::scoped_lock lock(mutex_);
            const auto it = entries_.find(*key);
            if (it == entries_.end())
                return false;

            const auto& entry = it->second;
            if (now >= entry.expires_at)
            {
                entries_.erase(it);
                return false;
            }

            const auto elapsed = static_cast<uint32_t>(
                std::chrono::duration_cast<std::chrono::seconds>(now - entry.stored_at).count());

            response_out = entry.response;
            if (response_out.size() >= 2)
            {
                // Stamp the caller's transaction ID.
                response_out[0] = query[0];
                response_out[1] = query[1];
            }
            adjust_response_ttls(response_out, elapsed);
            return true;
        }

        /**
         * @brief Stores a raw DNS response message in the cache if it is cacheable.
         * @param response Raw DNS response payload (starting at the 12-byte DNS header).
         * @param response_size Length of @p response in bytes.
         * @return true if the entry was stored, false otherwise.
         */
        bool store(const uint8_t* const response, const std::size_t response_size)
        {
            if (response == nullptr || response_size < 12)
                return false;

            // Must be a response (QR == 1) and not truncated (TC == 0).
            if ((response[2] & 0x80) == 0 || (response[2] & 0x02) != 0)
                return false;

            const auto rcode = static_cast<uint8_t>(response[3] & 0x0f);
            if (rcode != 0 && rcode != 3) // Only cache NOERROR and NXDOMAIN.
                return false;

            const auto key = parse_cache_key(response, response_size);
            if (!key)
                return false;

            const auto ttl_opt = extract_min_ttl(response, response_size);
            uint32_t ttl_seconds = ttl_opt.value_or(rcode == 3 ? default_negative_ttl_seconds : 0);
            if (ttl_seconds == 0)
                return false;

            if (rcode == 3)
                ttl_seconds = std::min(ttl_seconds, default_negative_ttl_seconds);
            ttl_seconds = std::clamp(ttl_seconds, min_ttl_seconds_, max_ttl_seconds_);

            const auto now = std::chrono::steady_clock::now();
            cache_entry entry;
            entry.response.assign(response, response + response_size);
            entry.stored_at = now;
            entry.expires_at = now + std::chrono::seconds(ttl_seconds);

            std::scoped_lock lock(mutex_);
            if (entries_.size() >= max_entries_ && entries_.find(*key) == entries_.end())
            {
                prune_expired_locked(now);
                if (entries_.size() >= max_entries_)
                    evict_oldest_locked();
            }

            entries_[*key] = std::move(entry);
            return true;
        }

        void clear()
        {
            std::scoped_lock lock(mutex_);
            entries_.clear();
        }

        [[nodiscard]] std::size_t size() const
        {
            std::scoped_lock lock(mutex_);
            return entries_.size();
        }

    private:
        struct cache_entry
        {
            std::vector<uint8_t> response;
            std::chrono::steady_clock::time_point stored_at;
            std::chrono::steady_clock::time_point expires_at;
        };

        mutable std::mutex mutex_;
        mutable std::unordered_map<std::string, cache_entry> entries_;
        std::size_t max_entries_;
        uint32_t min_ttl_seconds_;
        uint32_t max_ttl_seconds_;

        static uint16_t read_u16(const uint8_t* const p) noexcept
        {
            return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
        }

        static uint32_t read_u32(const uint8_t* const p) noexcept
        {
            return (static_cast<uint32_t>(p[0]) << 24) |
                (static_cast<uint32_t>(p[1]) << 16) |
                (static_cast<uint32_t>(p[2]) << 8) |
                static_cast<uint32_t>(p[3]);
        }

        static void write_u32(uint8_t* const p, const uint32_t value) noexcept
        {
            p[0] = static_cast<uint8_t>((value >> 24) & 0xff);
            p[1] = static_cast<uint8_t>((value >> 16) & 0xff);
            p[2] = static_cast<uint8_t>((value >> 8) & 0xff);
            p[3] = static_cast<uint8_t>(value & 0xff);
        }

        static bool skip_dns_name(const uint8_t* const message, const std::size_t size,
            std::size_t& offset) noexcept
        {
            std::size_t cursor = offset;
            std::size_t jumps = 0;
            bool jumped = false;

            while (cursor < size)
            {
                const auto len = message[cursor];
                if (len == 0)
                {
                    if (!jumped)
                        offset = cursor + 1;
                    return true;
                }
                if ((len & 0xc0) == 0xc0)
                {
                    if (cursor + 1 >= size || ++jumps > 16)
                        return false;
                    const auto target = static_cast<std::size_t>(((len & 0x3f) << 8) | message[cursor + 1]);
                    if (target >= size)
                        return false;
                    if (!jumped)
                        offset = cursor + 2;
                    jumped = true;
                    cursor = target;
                    continue;
                }
                if ((len & 0xc0) != 0 || cursor + 1 + len > size)
                    return false;
                cursor += 1 + len;
            }
            return false;
        }

        static std::optional<std::string> parse_cache_key(const uint8_t* const message, const std::size_t size)
        {
            if (message == nullptr || size < 12)
                return std::nullopt;

            const auto qdcount = read_u16(message + 4);
            if (qdcount != 1)
                return std::nullopt;

            std::string qname;
            std::size_t offset = 12;
            std::size_t jumps = 0;
            bool jumped = false;
            std::size_t after_question = 0;

            while (offset < size)
            {
                const auto len = message[offset];
                if (len == 0)
                {
                    if (!jumped)
                        after_question = offset + 1;
                    break;
                }
                if ((len & 0xc0) == 0xc0)
                {
                    if (offset + 1 >= size || ++jumps > 16)
                        return std::nullopt;
                    const auto target = static_cast<std::size_t>(((len & 0x3f) << 8) | message[offset + 1]);
                    if (target >= size)
                        return std::nullopt;
                    if (!jumped)
                        after_question = offset + 2;
                    jumped = true;
                    offset = target;
                    continue;
                }
                if ((len & 0xc0) != 0 || offset + 1 + len > size)
                    return std::nullopt;

                if (!qname.empty())
                    qname.push_back('.');
                for (std::size_t i = 0; i < len; ++i)
                {
                    auto ch = static_cast<char>(message[offset + 1 + i]);
                    if (ch >= 'A' && ch <= 'Z')
                        ch = static_cast<char>(ch - 'A' + 'a');
                    qname.push_back(ch);
                }
                offset += 1 + len;
            }

            if (after_question == 0 || after_question + 4 > size)
                return std::nullopt;

            const auto qtype = read_u16(message + after_question);
            const auto qclass = read_u16(message + after_question + 2);
            qname.reserve(qname.size() + 5);
            qname.push_back('|');
            qname.push_back(static_cast<char>((qtype >> 8) & 0xff));
            qname.push_back(static_cast<char>(qtype & 0xff));
            qname.push_back(static_cast<char>((qclass >> 8) & 0xff));
            qname.push_back(static_cast<char>(qclass & 0xff));
            return qname;
        }

        static std::optional<uint32_t> extract_min_ttl(const uint8_t* const message, const std::size_t size) noexcept
        {
            const auto qdcount = read_u16(message + 4);
            const auto ancount = read_u16(message + 6);
            const auto nscount = read_u16(message + 8);
            std::size_t offset = 12;

            for (uint16_t i = 0; i < qdcount; ++i)
            {
                if (!skip_dns_name(message, size, offset) || offset + 4 > size)
                    return std::nullopt;
                offset += 4;
            }

            std::optional<uint32_t> min_ttl;
            const auto total_rrs = static_cast<std::size_t>(ancount) + static_cast<std::size_t>(nscount);
            for (std::size_t i = 0; i < total_rrs; ++i)
            {
                if (!skip_dns_name(message, size, offset) || offset + 10 > size)
                    return min_ttl;
                const auto rtype = read_u16(message + offset);
                const auto ttl = read_u32(message + offset + 4);
                const auto rdlength = read_u16(message + offset + 8);
                offset += 10;
                if (offset + rdlength > size)
                    return min_ttl;
                offset += rdlength;

                if (rtype == 41) // EDNS0 OPT pseudo-record
                    continue;
                if (!min_ttl || ttl < *min_ttl)
                    min_ttl = ttl;
            }

            return min_ttl;
        }

        static void adjust_response_ttls(std::vector<uint8_t>& message, const uint32_t elapsed) noexcept
        {
            if (elapsed == 0 || message.size() < 12)
                return;

            const auto size = message.size();
            const auto qdcount = read_u16(message.data() + 4);
            const auto ancount = read_u16(message.data() + 6);
            const auto nscount = read_u16(message.data() + 8);
            std::size_t offset = 12;

            for (uint16_t i = 0; i < qdcount; ++i)
            {
                if (!skip_dns_name(message.data(), size, offset) || offset + 4 > size)
                    return;
                offset += 4;
            }

            const auto total_rrs = static_cast<std::size_t>(ancount) + static_cast<std::size_t>(nscount);
            for (std::size_t i = 0; i < total_rrs; ++i)
            {
                if (!skip_dns_name(message.data(), size, offset) || offset + 10 > size)
                    return;
                const auto rtype = read_u16(message.data() + offset);
                const auto ttl = read_u32(message.data() + offset + 4);
                const auto rdlength = read_u16(message.data() + offset + 8);
                if (offset + 10 + rdlength > size)
                    return;

                if (rtype != 41)
                {
                    const auto updated = ttl > elapsed ? ttl - elapsed : 1u;
                    write_u32(message.data() + offset + 4, updated);
                }
                offset += 10 + rdlength;
            }
        }

        void prune_expired_locked(const std::chrono::steady_clock::time_point now) const
        {
            for (auto it = entries_.begin(); it != entries_.end(); )
            {
                if (now >= it->second.expires_at)
                    it = entries_.erase(it);
                else
                    ++it;
            }
        }

        void evict_oldest_locked() const
        {
            if (entries_.empty())
                return;
            auto oldest = entries_.begin();
            for (auto it = entries_.begin(); it != entries_.end(); ++it)
            {
                if (it->second.expires_at < oldest->second.expires_at)
                    oldest = it;
            }
            entries_.erase(oldest);
        }
    };
}
