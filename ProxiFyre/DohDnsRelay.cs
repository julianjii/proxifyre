using NLog;
using ProxiFyre.Configuration;
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using System.Threading;

namespace ProxiFyre
{
    /// <summary>
    /// Managed DNS-over-HTTPS (RFC 8484) relay used when dns.dohUrl is configured. The native
    /// router redirects port-53 UDP/TCP DNS to local listener sockets owned by this class; the
    /// relay forwards each conventional DNS message directly (without a SOCKS5 proxy) to the
    /// configured DoH endpoint over HTTPS and answers from an in-memory TTL cache when possible.
    /// </summary>
    internal sealed class DohDnsRelay : IDisposable
    {
        private static readonly Logger Logger = LogManager.GetCurrentClassLogger();

        private const int UdpAnswerLimitIpv4 = 1280 - 20 - 8 - 10;
        private const int UdpAnswerLimitIpv6 = 1280 - 40 - 8 - 22;
        private const int MaxConcurrentQueries = 128;

        private readonly DohEndpoint _endpoint;
        private readonly DohConnectionPool _pool;
        private readonly DohDnsCache _cache;
        private readonly CancellationTokenSource _stopping = new CancellationTokenSource();
        private readonly SemaphoreSlim _udpLimits = new SemaphoreSlim(MaxConcurrentQueries, MaxConcurrentQueries);
        private readonly object _clientsLock = new object();
        private readonly HashSet<Socket> _tcpClients = new HashSet<Socket>();
        private readonly List<Thread> _threads = new List<Thread>();

        private Socket _udpV4;
        private Socket _udpV6;
        private Socket _tcpV4;
        private Socket _tcpV6;
        private readonly object _udpV4SendLock = new object();
        private readonly object _udpV6SendLock = new object();

        private int _started;
        private int _disposed;
        private long _resolveFailureCount;
        private long _lastResolveFailureLogUtcTicks;

        public DohDnsRelay(DohEndpoint endpoint)
        {
            _endpoint = endpoint ?? throw new ArgumentNullException(nameof(endpoint));

            // Resolved once here, before the native filter is started, so resolving the DoH host
            // cannot recurse into the port-53 redirect owned by this relay.
            var addresses = ResolveEndpointAddresses(endpoint);
            var factory = new DohConnectionFactory(endpoint, addresses);
            _pool = new DohConnectionPool(factory, MaxConcurrentQueries);
            _cache = new DohDnsCache();

            UdpPortV4 = 0;
            UdpPortV6 = 0;
            TcpPortV4 = 0;
            TcpPortV6 = 0;
        }

        public int UdpPortV4 { get; private set; }
        public int UdpPortV6 { get; private set; }
        public int TcpPortV4 { get; private set; }
        public int TcpPortV6 { get; private set; }

        /// <summary>
        /// Binds the four local listener sockets before the native router starts so that the
        /// router can redirect DNS traffic to them. Throws when a listener cannot be bound.
        /// </summary>
        public void Start()
        {
            if (Interlocked.Exchange(ref _started, 1) != 0)
                throw new InvalidOperationException("The DoH DNS relay is already started.");

            try
            {
                // IPv4 listeners are mandatory; IPv6 listeners are optional like the native IPv6
                // redirect pairs, so a host with IPv6 disabled still gets IPv4 DNS over DoH.
                _udpV4 = CreateUdpListener(AddressFamily.InterNetwork, out var udpV4);
                UdpPortV4 = udpV4;
                _tcpV4 = CreateTcpListener(AddressFamily.InterNetwork, out var tcpV4);
                TcpPortV4 = tcpV4;

                try
                {
                    _udpV6 = CreateUdpListener(AddressFamily.InterNetworkV6, out var udpV6);
                    _tcpV6 = CreateTcpListener(AddressFamily.InterNetworkV6, out var tcpV6);
                    UdpPortV6 = udpV6;
                    TcpPortV6 = tcpV6;
                }
                catch (Exception ex)
                {
                    Logger.Warn("DNS DoH relay: IPv6 listeners could not be opened (IPv6 DNS stays blocked): {0}", ex.Message);
                    CloseSocket(ref _udpV6);
                    CloseSocket(ref _tcpV6);
                    UdpPortV6 = 0;
                    TcpPortV6 = 0;
                }

                StartThread("ProxiFyre DoH UDP v4", () => UdpLoop(_udpV4, false, _udpV4SendLock));
                StartThread("ProxiFyre DoH TCP v4", () => TcpAcceptLoop(_tcpV4, false));
                if (_udpV6 != null)
                    StartThread("ProxiFyre DoH UDP v6", () => UdpLoop(_udpV6, true, _udpV6SendLock));
                if (_tcpV6 != null)
                    StartThread("ProxiFyre DoH TCP v6", () => TcpAcceptLoop(_tcpV6, true));

                Logger.Info(
                    "DNS DoH relay listening for redirected port-53 DNS: UDP {0}/{1}, TCP {2}/{3}, endpoint {4} (direct, cached).",
                    UdpPortV4, UdpPortV6, TcpPortV4, TcpPortV6, _endpoint);
            }
            catch
            {
                CloseListenerSockets();
                throw;
            }
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
                return;

            try
            {
                _stopping.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }

            CloseListenerSockets();

            List<Socket> clients;
            lock (_clientsLock)
            {
                clients = new List<Socket>(_tcpClients);
                _tcpClients.Clear();
            }
            foreach (var client in clients)
            {
                try { client.Close(); } catch { }
            }

            foreach (var thread in _threads)
            {
                try
                {
                    if (thread.IsAlive)
                        thread.Join(2000);
                }
                catch
                {
                }
            }

            _pool.Dispose();
            // _stopping and _udpLimits are intentionally left undisposed: queued worker callbacks
            // may still observe the cancellation flag or release the semaphore after disposal.
        }

        private static IList<IPAddress> ResolveEndpointAddresses(DohEndpoint endpoint)
        {
            if (endpoint.IsIpLiteral)
                return new[] { endpoint.Address };

            var resolved = Dns.GetHostAddresses(endpoint.Host);
            var ipv4 = new List<IPAddress>();
            var ipv6 = new List<IPAddress>();
            foreach (var address in resolved)
            {
                if (address == null)
                    continue;
                if (address.AddressFamily == AddressFamily.InterNetwork)
                {
                    if (!address.Equals(IPAddress.Any) && !address.Equals(IPAddress.Broadcast) && !IsMulticast(address))
                        ipv4.Add(address);
                }
                else if (address.AddressFamily == AddressFamily.InterNetworkV6)
                {
                    if (!address.Equals(IPAddress.IPv6Any) && !address.IsIPv6Multicast && !address.IsIPv4MappedToIPv6 && !address.IsIPv6LinkLocal)
                        ipv6.Add(address);
                }
            }

            if (ipv4.Count == 0 && ipv6.Count == 0)
                throw new InvalidOperationException(
                    "The DoH host '" + endpoint.Host + "' did not resolve to a usable IP address.");

            // Prefer IPv4, falling back to IPv6 per connection attempt.
            var result = new List<IPAddress>(ipv4.Count + ipv6.Count);
            result.AddRange(ipv4);
            result.AddRange(ipv6);
            return result;
        }

        private static bool IsMulticast(IPAddress address)
        {
            var bytes = address.GetAddressBytes();
            return bytes.Length == 4 && bytes[0] >= 224 && bytes[0] <= 239;
        }

        private void StartThread(string name, ThreadStart body)
        {
            var thread = new Thread(body) { IsBackground = true, Name = name };
            _threads.Add(thread);
            thread.Start();
        }

        private void CloseListenerSockets()
        {
            CloseSocket(ref _udpV4);
            CloseSocket(ref _udpV6);
            CloseSocket(ref _tcpV4);
            CloseSocket(ref _tcpV6);
        }

        private static void CloseSocket(ref Socket socket)
        {
            var current = Interlocked.Exchange(ref socket, null);
            if (current == null)
                return;
            try { current.Close(); } catch { }
        }

        private static Socket CreateUdpListener(AddressFamily family, out int port)
        {
            var socket = new Socket(family, SocketType.Dgram, ProtocolType.Udp);
            try
            {
                if (family == AddressFamily.InterNetworkV6)
                    socket.DualMode = false;
                socket.Bind(new IPEndPoint(
                    family == AddressFamily.InterNetwork ? IPAddress.Any : IPAddress.IPv6Any, 0));
                socket.ReceiveTimeout = 500;
                port = ((IPEndPoint)socket.LocalEndPoint).Port;
                return socket;
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }

        private static Socket CreateTcpListener(AddressFamily family, out int port)
        {
            var socket = new Socket(family, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                if (family == AddressFamily.InterNetworkV6)
                    socket.DualMode = false;
                socket.Bind(new IPEndPoint(
                    family == AddressFamily.InterNetwork ? IPAddress.Any : IPAddress.IPv6Any, 0));
                socket.Listen(64);
                port = ((IPEndPoint)socket.LocalEndPoint).Port;
                return socket;
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }

        private byte[] ResolveWithCache(byte[] query)
        {
            byte[] cached;
            if (_cache.TryGet(query, out cached))
                return cached;

            var response = _pool.Send(query);
            if (response == null || response.Length < 12)
                return response;

            _cache.Put(query, response);
            return response;
        }

        private void UdpLoop(Socket listener, bool ipv6, object sendLock)
        {
            var buffer = new byte[65535];
            while (!_stopping.IsCancellationRequested)
            {
                EndPoint remote = new IPEndPoint(ipv6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
                int received;
                try
                {
                    received = listener.ReceiveFrom(buffer, ref remote);
                }
                catch (SocketException ex) when (ex.SocketErrorCode == SocketError.TimedOut)
                {
                    continue;
                }
                catch (SocketException)
                {
                    if (_stopping.IsCancellationRequested)
                        break;
                    continue;
                }
                catch (ObjectDisposedException)
                {
                    break;
                }

                if (received <= 0)
                    continue;

                int headerLength;
                if (!TryGetUdpHeaderLength(ipv6, buffer, received, out headerLength) ||
                    received < headerLength + 12)
                    continue;

                var header = new byte[headerLength];
                Array.Copy(buffer, header, headerLength);
                var query = new byte[received - headerLength];
                Array.Copy(buffer, headerLength, query, 0, query.Length);

                if (!_udpLimits.Wait(0))
                {
                    Logger.Debug("DNS DoH: dropping UDP query because too many queries are in flight.");
                    continue;
                }

                var endpoint = remote;
                ThreadPool.QueueUserWorkItem(_ =>
                {
                    try
                    {
                        if (_stopping.IsCancellationRequested)
                            return;

                        byte[] response;
                        try
                        {
                            response = ResolveWithCache(query);
                        }
                        catch (Exception ex)
                        {
                            LogResolveFailure(ex);
                            return;
                        }

                        if (response == null || response.Length < 12)
                            return;

                        var answer = TruncateForUdp(response, ipv6
                            ? UdpAnswerLimitIpv6
                            : UdpAnswerLimitIpv4);
                        var reply = new byte[header.Length + answer.Length];
                        Array.Copy(header, reply, header.Length);
                        Array.Copy(answer, 0, reply, header.Length, answer.Length);

                        lock (sendLock)
                        {
                            try { listener.SendTo(reply, endpoint); }
                            catch (ObjectDisposedException) { }
                            catch (SocketException) { }
                        }
                    }
                    finally
                    {
                        _udpLimits.Release();
                    }
                });
            }
        }

        private static bool TryGetUdpHeaderLength(bool ipv6, byte[] packet, int length, out int headerLength)
        {
            headerLength = 0;
            if (length < 4)
                return false;
            var expectedAtyp = ipv6 ? (byte)0x04 : (byte)0x01;
            if (packet[3] != expectedAtyp)
                return false;
            headerLength = ipv6 ? 22 : 10;
            return length >= headerLength;
        }

        private void TcpAcceptLoop(Socket listener, bool ipv6)
        {
            while (!_stopping.IsCancellationRequested)
            {
                Socket client;
                try
                {
                    if (!listener.Poll(500000, SelectMode.SelectRead))
                        continue;
                    client = listener.Accept();
                }
                catch (SocketException)
                {
                    if (_stopping.IsCancellationRequested)
                        break;
                    continue;
                }
                catch (ObjectDisposedException)
                {
                    break;
                }

                try
                {
                    client.NoDelay = true;
                    client.ReceiveTimeout = 30000;
                    client.SendTimeout = 15000;
                }
                catch
                {
                    try { client.Close(); } catch { }
                    continue;
                }

                lock (_clientsLock)
                    _tcpClients.Add(client);

                ThreadPool.QueueUserWorkItem(_ => HandleTcpClient(client));
            }
        }

        private void HandleTcpClient(Socket client)
        {
            try
            {
                using (var stream = new NetworkStream(client, true))
                {
                    var lengthBuffer = new byte[2];
                    while (!_stopping.IsCancellationRequested)
                    {
                        if (!ReadExactly(stream, lengthBuffer, 2))
                            break;

                        var length = (lengthBuffer[0] << 8) | lengthBuffer[1];
                        if (length == 0)
                            break;

                        var query = new byte[length];
                        if (!ReadExactly(stream, query, length))
                            break;

                        byte[] response;
                        try
                        {
                            response = ResolveWithCache(query);
                        }
                        catch (Exception ex)
                        {
                            LogResolveFailure(ex);
                            break;
                        }

                        if (response == null || response.Length < 12 || response.Length > 65535)
                            break;

                        var header = new[] { (byte)(response.Length >> 8), (byte)(response.Length & 0xff) };
                        stream.Write(header, 0, 2);
                        stream.Write(response, 0, response.Length);
                        stream.Flush();
                    }
                }
            }
            catch
            {
            }
            finally
            {
                lock (_clientsLock)
                    _tcpClients.Remove(client);
                try { client.Close(); } catch { }
            }
        }

        private static bool ReadExactly(Stream stream, byte[] buffer, int count)
        {
            var offset = 0;
            while (offset < count)
            {
                var read = stream.Read(buffer, offset, count - offset);
                if (read <= 0)
                    return false;
                offset += read;
            }
            return true;
        }

        private void LogResolveFailure(Exception ex)
        {
            var failed = Interlocked.Increment(ref _resolveFailureCount);
            var now = DateTime.UtcNow.Ticks;
            var last = Interlocked.Read(ref _lastResolveFailureLogUtcTicks);
            if (failed == 1 || now - last >= TimeSpan.TicksPerMinute)
            {
                if (Interlocked.CompareExchange(ref _lastResolveFailureLogUtcTicks, now, last) == last)
                    Logger.Warn("DNS DoH: query to {0} failed: {1}", _endpoint, ex.Message);
            }
        }

        private static byte[] TruncateForUdp(byte[] response, int limit)
        {
            if (response.Length <= limit)
                return response;

            var scratch = new byte[limit];
            Array.Copy(response, scratch, limit);
            scratch[2] |= 0x02; // Truncated (TC)

            var qdCount = (scratch[4] << 8) | scratch[5];
            var questionEnd = 12;
            var validQuestion = true;
            for (var i = 0; i < qdCount; i++)
            {
                var guard = 0;
                while (true)
                {
                    if (questionEnd >= scratch.Length || ++guard > 255)
                    {
                        validQuestion = false;
                        break;
                    }

                    var length = scratch[questionEnd++];
                    if (length == 0)
                        break;
                    if ((length & 0xc0) == 0xc0)
                    {
                        questionEnd++;
                        break;
                    }
                    questionEnd += length;
                }
                if (!validQuestion || questionEnd + 4 > scratch.Length)
                {
                    validQuestion = false;
                    break;
                }
                questionEnd += 4;
            }

            if (!validQuestion)
            {
                questionEnd = 12;
                scratch[4] = 0;
                scratch[5] = 0;
            }

            scratch[6] = 0;
            scratch[7] = 0;
            scratch[8] = 0;
            scratch[9] = 0;
            scratch[10] = 0;
            scratch[11] = 0;

            var truncated = new byte[questionEnd];
            Array.Copy(scratch, truncated, questionEnd);
            return truncated;
        }
    }

    /// <summary>
    /// TTL-aware in-memory cache for DNS responses received over DoH. Entries are keyed by the
    /// complete query message with its DNS ID removed (so flags, EDNS options, and questions
    /// all participate), and cached responses have their TTLs decremented on later hits.
    /// </summary>
    internal sealed class DohDnsCache
    {
        private const int DefaultMaxEntries = 4096;
        private const int MaximumCacheTtlSeconds = 86400;

        private sealed class CacheEntry
        {
            public byte[] Response;
            public long StoredUtcTicks;
            public int TtlSeconds;
        }

        private readonly Dictionary<ulong, CacheEntry> _entries = new Dictionary<ulong, CacheEntry>();
        private readonly object _lock = new object();
        private readonly int _maxEntries;
        private long _hits;
        private long _misses;

        public DohDnsCache() : this(DefaultMaxEntries)
        {
        }

        public DohDnsCache(int maxEntries)
        {
            _maxEntries = maxEntries > 0 ? maxEntries : DefaultMaxEntries;
        }

        public long Hits => Interlocked.Read(ref _hits);
        public long Misses => Interlocked.Read(ref _misses);
        public int Count
        {
            get
            {
                lock (_lock)
                    return _entries.Count;
            }
        }

        /// <summary>
        /// Returns a copy of the cached answer for @p query with its DNS ID restored and TTLs
        /// reduced by the age of the entry.
        /// </summary>
        public bool TryGet(byte[] query, out byte[] response)
        {
            response = null;
            if (query == null || query.Length < 12)
                return false;

            var key = BuildKey(query);
            lock (_lock)
            {
                CacheEntry entry;
                if (!_entries.TryGetValue(key, out entry))
                {
                    Interlocked.Increment(ref _misses);
                    return false;
                }

                var nowTicks = DateTime.UtcNow.Ticks;
                var elapsed = (int)(Math.Max(0L, nowTicks - entry.StoredUtcTicks) / TimeSpan.TicksPerSecond);
                if (elapsed >= entry.TtlSeconds)
                {
                    _entries.Remove(key);
                    Interlocked.Increment(ref _misses);
                    return false;
                }

                var copy = new byte[entry.Response.Length];
                Array.Copy(entry.Response, copy, copy.Length);
                if (elapsed > 0)
                    AdjustTtls(copy, elapsed);
                copy[0] = query[0];
                copy[1] = query[1];
                Interlocked.Increment(ref _hits);
                response = copy;
                return true;
            }
        }

        /// <summary>
        /// Caches @p response under @p query when the response is cacheable (NOERROR or
        /// NXDOMAIN, not truncated, with a positive TTL). Cached copies store a zero DNS ID.
        /// </summary>
        public void Put(byte[] query, byte[] response)
        {
            if (query == null || query.Length < 12 || response == null || response.Length < 12)
                return;

            var ttl = ComputeCacheTtl(response);
            if (ttl <= 0)
                return;

            var stored = new byte[response.Length];
            Array.Copy(response, stored, stored.Length);
            stored[0] = 0;
            stored[1] = 0;

            var key = BuildKey(query);
            lock (_lock)
            {
                if (!_entries.ContainsKey(key) && _entries.Count >= _maxEntries)
                    EvictLocked();
                _entries[key] = new CacheEntry
                {
                    Response = stored,
                    StoredUtcTicks = DateTime.UtcNow.Ticks,
                    TtlSeconds = ttl
                };
            }
        }

        public void Clear()
        {
            lock (_lock)
                _entries.Clear();
        }

        private void EvictLocked()
        {
            var nowTicks = DateTime.UtcNow.Ticks;
            var expired = new List<ulong>();
            foreach (var pair in _entries)
            {
                var elapsed = (int)(Math.Max(0L, nowTicks - pair.Value.StoredUtcTicks) / TimeSpan.TicksPerSecond);
                if (elapsed >= pair.Value.TtlSeconds)
                    expired.Add(pair.Key);
            }
            if (expired.Count > 0)
            {
                foreach (var key in expired)
                    _entries.Remove(key);
                return;
            }

            // Still full of live entries: drop an arbitrary one to bound memory usage.
            foreach (var key in _entries.Keys)
            {
                _entries.Remove(key);
                break;
            }
        }

        private static ulong BuildKey(byte[] query)
        {
            const ulong offsetBasis = 14695981039346656037UL;
            const ulong prime = 1099511628211UL;
            var hash = offsetBasis;
            hash ^= (ulong)query.Length;
            hash *= prime;
            // Ignore the 2-byte DNS ID at offsets 0..1.
            for (var i = 2; i < query.Length; i++)
            {
                hash ^= query[i];
                hash *= prime;
            }
            return hash;
        }

        private static int ComputeCacheTtl(byte[] message)
        {
            if (message.Length < 12)
                return 0;
            if ((message[2] & 0x02) != 0)
                return 0; // Do not cache truncated answers.

            var rcode = message[3] & 0x0f;
            if (rcode != 0 && rcode != 3)
                return 0; // Cache only NOERROR and NXDOMAIN.

            var qdCount = ReadUInt16(message, 4);
            var recordCount = ReadUInt16(message, 6) + ReadUInt16(message, 8) + ReadUInt16(message, 10);
            var position = SkipQuestions(message, qdCount, 12);
            if (position < 0)
                return 0;

            long minimumTtl = long.MaxValue;
            var sawRecord = false;
            for (var i = 0; i < recordCount; i++)
            {
                int type, ttlOffset, rdataOffset, rdataLength;
                if (!ReadRecordHeader(message, ref position, out type, out ttlOffset, out rdataOffset, out rdataLength))
                    return 0;

                if (type != 41) // OPT pseudo-RR has no DNS TTL.
                {
                    sawRecord = true;
                    long ttl = ReadUInt32(message, ttlOffset);
                    if (type == 6 && rdataLength >= 20)
                    {
                        // RFC 2308: negative caching uses the minimum of the SOA TTL and MINIMUM.
                        ttl = Math.Min(ttl, ReadUInt32(message, rdataOffset + rdataLength - 4));
                    }
                    if (ttl < minimumTtl)
                        minimumTtl = ttl;
                }
                position = rdataOffset + rdataLength;
            }

            if (!sawRecord || minimumTtl <= 0)
                return 0;
            if (minimumTtl > MaximumCacheTtlSeconds)
                return MaximumCacheTtlSeconds;
            return (int)minimumTtl;
        }

        private static void AdjustTtls(byte[] message, int elapsedSeconds)
        {
            var qdCount = ReadUInt16(message, 4);
            var recordCount = ReadUInt16(message, 6) + ReadUInt16(message, 8) + ReadUInt16(message, 10);
            var position = SkipQuestions(message, qdCount, 12);
            if (position < 0)
                return;

            for (var i = 0; i < recordCount; i++)
            {
                int type, ttlOffset, rdataOffset, rdataLength;
                if (!ReadRecordHeader(message, ref position, out type, out ttlOffset, out rdataOffset, out rdataLength))
                    return;
                if (type != 41)
                {
                    var ttl = ReadUInt32(message, ttlOffset);
                    var adjusted = ttl > (uint)elapsedSeconds ? ttl - (uint)elapsedSeconds : 0u;
                    WriteUInt32(message, ttlOffset, adjusted);
                }
                position = rdataOffset + rdataLength;
            }
        }

        private static int SkipQuestions(byte[] message, int qdCount, int start)
        {
            var position = start;
            for (var i = 0; i < qdCount; i++)
            {
                if (!SkipName(message, ref position) || position + 4 > message.Length)
                    return -1;
                position += 4;
            }
            return position;
        }

        private static bool ReadRecordHeader(byte[] message, ref int position, out int type,
            out int ttlOffset, out int rdataOffset, out int rdataLength)
        {
            type = 0;
            ttlOffset = 0;
            rdataOffset = 0;
            rdataLength = 0;
            if (!SkipName(message, ref position) || position + 10 > message.Length)
                return false;

            type = ReadUInt16(message, position);
            ttlOffset = position + 4;
            rdataLength = ReadUInt16(message, position + 8);
            rdataOffset = position + 10;
            return rdataOffset + rdataLength <= message.Length;
        }

        private static bool SkipName(byte[] message, ref int position)
        {
            var guard = 0;
            while (true)
            {
                if (position >= message.Length || ++guard > 127)
                    return false;
                var length = message[position++];
                if (length == 0)
                    return true;
                if ((length & 0xc0) == 0xc0)
                {
                    if (position >= message.Length)
                        return false;
                    position++;
                    return true;
                }
                if ((length & 0xc0) != 0)
                    return false;
                position += length;
                if (position > message.Length)
                    return false;
            }
        }

        private static int ReadUInt16(byte[] buffer, int offset)
        {
            return (buffer[offset] << 8) | buffer[offset + 1];
        }

        private static uint ReadUInt32(byte[] buffer, int offset)
        {
            return ((uint)buffer[offset] << 24) | ((uint)buffer[offset + 1] << 16) |
                   ((uint)buffer[offset + 2] << 8) | buffer[offset + 3];
        }

        private static void WriteUInt32(byte[] buffer, int offset, uint value)
        {
            buffer[offset] = (byte)(value >> 24);
            buffer[offset + 1] = (byte)(value >> 16);
            buffer[offset + 2] = (byte)(value >> 8);
            buffer[offset + 3] = (byte)value;
        }
    }

    /// <summary>
    /// Pool of persistent HTTPS connections to the DoH endpoint, used directly (no SOCKS5
    /// proxy). One connection carries sequential RFC 8484 POST requests with HTTP/1.1 keep-alive;
    /// a broken or stale connection is replaced on retry.
    /// </summary>
    internal sealed class DohConnectionPool : IDisposable
    {
        private readonly DohConnectionFactory _factory;
        private readonly SemaphoreSlim _slots;
        private readonly object _lock = new object();
        private readonly Stack<DohConnection> _idle = new Stack<DohConnection>();
        private readonly HashSet<DohConnection> _all = new HashSet<DohConnection>();
        private int _disposed;

        public DohConnectionPool(DohConnectionFactory factory, int maxConcurrency)
        {
            _factory = factory;
            _slots = new SemaphoreSlim(maxConcurrency, maxConcurrency);
        }

        public byte[] Send(byte[] query)
        {
            _slots.Wait();
            try
            {
                for (var attempt = 0; ; attempt++)
                {
                    DohConnection connection = null;
                    try
                    {
                        connection = TakeIdle();
                        if (connection == null)
                        {
                            connection = _factory.CreateConnection();
                            lock (_lock)
                            {
                                if (_disposed != 0)
                                {
                                    connection.Dispose();
                                    throw new ObjectDisposedException(nameof(DohConnectionPool));
                                }
                                _all.Add(connection);
                            }
                        }

                        var response = connection.Send(query);
                        if (connection.CanReuse)
                            ReturnIdle(connection);
                        else
                            Remove(connection);
                        return response;
                    }
                    catch
                    {
                        if (connection != null)
                            Remove(connection);
                        if (attempt == 0 && Volatile.Read(ref _disposed) == 0)
                            continue;
                        throw;
                    }
                }
            }
            finally
            {
                _slots.Release();
            }
        }

        private DohConnection TakeIdle()
        {
            lock (_lock)
            {
                if (_disposed != 0)
                    throw new ObjectDisposedException(nameof(DohConnectionPool));
                if (_idle.Count == 0)
                    return null;
                return _idle.Pop();
            }
        }

        private void ReturnIdle(DohConnection connection)
        {
            var dispose = false;
            lock (_lock)
            {
                if (_disposed != 0 || !connection.CanReuse)
                {
                    _all.Remove(connection);
                    dispose = true;
                }
                else
                {
                    _idle.Push(connection);
                }
            }
            if (dispose)
                connection.Dispose();
        }

        private void Remove(DohConnection connection)
        {
            lock (_lock)
            {
                _all.Remove(connection);
            }
            connection.Dispose();
        }

        public void Dispose()
        {
            List<DohConnection> all;
            lock (_lock)
            {
                if (_disposed != 0)
                    return;
                _disposed = 1;
                all = new List<DohConnection>(_all);
                _all.Clear();
                _idle.Clear();
            }

            foreach (var connection in all)
            {
                try { connection.Dispose(); } catch { }
            }
        }
    }

    /// <summary>
    /// Creates direct HTTPS connections to one DoH endpoint using IP addresses resolved once at
    /// startup (so no local port-53 DNS lookup is needed after the filter starts).
    /// </summary>
    internal sealed class DohConnectionFactory
    {
        private readonly DohEndpoint _endpoint;
        private readonly IList<IPAddress> _addresses;

        public DohConnectionFactory(DohEndpoint endpoint, IList<IPAddress> addresses)
        {
            _endpoint = endpoint;
            _addresses = addresses;
        }

        public DohConnection CreateConnection()
        {
            return new DohConnection(this);
        }

        internal DohEndpoint Endpoint => _endpoint;
        internal IList<IPAddress> Addresses => _addresses;
    }

    internal sealed class DohConnection : IDisposable
    {
        private const int ConnectTimeoutMs = 5000;

        private readonly DohConnectionFactory _factory;
        private Socket _socket;
        private SslStream _tls;
        private DohBufferedReader _reader;
        private int _disposed;

        public DohConnection(DohConnectionFactory factory)
        {
            _factory = factory;
            try
            {
                Exception lastError = null;
                var endpoint = factory.Endpoint;
                foreach (var address in factory.Addresses)
                {
                    var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
                    try
                    {
                        socket.NoDelay = true;
                        socket.ReceiveTimeout = 10000;
                        socket.SendTimeout = 10000;
                        ConnectWithTimeout(socket, new IPEndPoint(address, endpoint.Port));
                        _socket = socket;
                        break;
                    }
                    catch (Exception ex)
                    {
                        lastError = ex;
                        try { socket.Dispose(); } catch { }
                    }
                }

                if (_socket == null)
                    throw new IOException("Could not connect to the DoH endpoint '" + endpoint + "'.", lastError);

                var network = new NetworkStream(_socket, false);
                var targetHost = endpoint.IsIpLiteral ? endpoint.Address.ToString() : endpoint.Host;
                _tls = new SslStream(network, false);
                _tls.AuthenticateAsClient(targetHost, null, SslProtocols.Tls12, false);
                _reader = new DohBufferedReader(_tls);
            }
            catch
            {
                Dispose();
                throw;
            }
        }

        public bool CanReuse { get; private set; } = true;

        private static void ConnectWithTimeout(Socket socket, IPEndPoint endpoint)
        {
            var asyncResult = socket.BeginConnect(endpoint, null, null);
            if (!asyncResult.AsyncWaitHandle.WaitOne(ConnectTimeoutMs))
            {
                try { socket.Close(); } catch { }
                throw new TimeoutException("Connection to " + endpoint + " timed out.");
            }
            socket.EndConnect(asyncResult);
        }

        public byte[] Send(byte[] query)
        {
            if (query == null || query.Length < 12 || query.Length > 65535)
                throw new InvalidDataException("DNS query size is invalid.");

            var wireQuery = new byte[query.Length];
            Array.Copy(query, wireQuery, query.Length);
            var originalId = new byte[] { query[0], query[1] };
            // RFC 8484 recommends a zero DNS ID for cache friendliness; the response ID is
            // restored to the client's original ID after the HTTPS exchange.
            wireQuery[0] = 0;
            wireQuery[1] = 0;

            var endpoint = _factory.Endpoint;
            var hostHeader = endpoint.IsIpv6 ? "[" + endpoint.Host + "]" : endpoint.Host;
            if (endpoint.Port != 443)
                hostHeader += ":" + endpoint.Port.ToString(System.Globalization.CultureInfo.InvariantCulture);

            var headerText =
                "POST " + endpoint.PathAndQuery + " HTTP/1.1\r\n" +
                "Host: " + hostHeader + "\r\n" +
                "User-Agent: ProxiFyre-DoH\r\n" +
                "Accept: application/dns-message\r\n" +
                "Content-Type: application/dns-message\r\n" +
                "Content-Length: " + wireQuery.Length.ToString(System.Globalization.CultureInfo.InvariantCulture) + "\r\n" +
                "Connection: keep-alive\r\n\r\n";
            var headerBytes = Encoding.ASCII.GetBytes(headerText);

            WriteAll(_tls, headerBytes);
            WriteAll(_tls, wireQuery);
            _tls.Flush();

            var statusLine = _reader.ReadLine(4096);
            var parts = statusLine.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2 || !parts[0].StartsWith("HTTP/1.", StringComparison.Ordinal))
                throw new IOException("The DoH endpoint returned an invalid HTTP status line.");

            int statusCode;
            if (!int.TryParse(parts[1], System.Globalization.NumberStyles.None,
                    System.Globalization.CultureInfo.InvariantCulture, out statusCode))
                throw new IOException("The DoH endpoint returned an invalid HTTP status code.");

            var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            while (true)
            {
                var line = _reader.ReadLine(16384);
                if (line.Length == 0)
                    break;
                var colon = line.IndexOf(':');
                if (colon <= 0)
                    continue;
                var name = line.Substring(0, colon).Trim();
                var value = line.Substring(colon + 1).Trim();
                string existing;
                headers[name] = headers.TryGetValue(name, out existing) ? existing + ", " + value : value;
            }

            if (statusCode != 200)
                throw new IOException("The DoH endpoint returned HTTP " + statusCode + ".");

            string contentType;
            if (headers.TryGetValue("Content-Type", out contentType) &&
                contentType.IndexOf("application/dns-message", StringComparison.OrdinalIgnoreCase) < 0)
                throw new IOException("The DoH endpoint returned an unexpected content type.");

            var closeConnection = parts[0] == "HTTP/1.0" &&
                                  !(headers.TryGetValue("Connection", out var connection) &&
                                    connection.IndexOf("keep-alive", StringComparison.OrdinalIgnoreCase) >= 0);
            string headerValue;
            if (headers.TryGetValue("Connection", out headerValue) &&
                headerValue.IndexOf("close", StringComparison.OrdinalIgnoreCase) >= 0)
                closeConnection = true;

            byte[] body;
            string transferEncoding;
            string contentLengthText;
            if (headers.TryGetValue("Transfer-Encoding", out transferEncoding) &&
                transferEncoding.IndexOf("chunked", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                body = ReadChunkedBody();
            }
            else if (headers.TryGetValue("Content-Length", out contentLengthText))
            {
                int contentLength;
                if (!int.TryParse(contentLengthText, System.Globalization.NumberStyles.None,
                        System.Globalization.CultureInfo.InvariantCulture, out contentLength) ||
                    contentLength < 0 || contentLength > 65535)
                    throw new IOException("The DoH endpoint returned an invalid Content-Length.");
                body = new byte[contentLength];
                _reader.ReadExact(body, 0, contentLength);
            }
            else
            {
                body = _reader.ReadToEnd(65535);
                closeConnection = true;
            }

            if (closeConnection)
                CanReuse = false;

            if (body.Length < 12 || body.Length > 65535)
                throw new IOException("The DoH endpoint returned an invalid DNS message.");
            if ((body[2] & 0x80) == 0)
                throw new IOException("The DoH endpoint response is not a DNS response.");

            body[0] = originalId[0];
            body[1] = originalId[1];
            return body;
        }

        private byte[] ReadChunkedBody()
        {
            using (var body = new MemoryStream())
            {
                while (true)
                {
                    var sizeLine = _reader.ReadLine(1024);
                    if (sizeLine.Length == 0)
                        throw new IOException("The DoH endpoint returned an invalid chunked response.");
                    var semicolon = sizeLine.IndexOf(';');
                    if (semicolon >= 0)
                        sizeLine = sizeLine.Substring(0, semicolon).Trim();
                    int chunkSize;
                    if (!int.TryParse(sizeLine, System.Globalization.NumberStyles.AllowHexSpecifier,
                            System.Globalization.CultureInfo.InvariantCulture, out chunkSize) ||
                        chunkSize < 0)
                        throw new IOException("The DoH endpoint returned an invalid chunk size.");

                    if (chunkSize == 0)
                    {
                        while (true)
                        {
                            var trailer = _reader.ReadLine(4096);
                            if (trailer.Length == 0)
                                break;
                        }
                        return body.ToArray();
                    }

                    if (body.Length + chunkSize > 65535)
                        throw new IOException("The DoH endpoint response is too large.");
                    var chunk = new byte[chunkSize];
                    _reader.ReadExact(chunk, 0, chunkSize);
                    body.Write(chunk, 0, chunkSize);

                    var crlf = new byte[2];
                    _reader.ReadExact(crlf, 0, 2);
                    if (crlf[0] != (byte)'\r' || crlf[1] != (byte)'\n')
                        throw new IOException("The DoH endpoint returned invalid chunk framing.");
                }
            }
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
                return;

            // Close the socket first so disposing the TLS stream cannot block for the send
            // timeout while trying to deliver a close_notify to an unresponsive endpoint.
            try { _socket?.Close(); } catch { }
            _socket = null;
            try { _tls?.Dispose(); } catch { }
            _tls = null;
        }

        private static void WriteAll(Stream stream, byte[] data)
        {
            stream.Write(data, 0, data.Length);
        }

        private static void ReadExactly(Stream stream, byte[] buffer, int count)
        {
            var offset = 0;
            while (offset < count)
            {
                var read = stream.Read(buffer, offset, count - offset);
                if (read <= 0)
                    throw new EndOfStreamException("The connection closed unexpectedly.");
                offset += read;
            }
        }
    }

    internal sealed class DohBufferedReader
    {
        private readonly Stream _stream;
        private readonly byte[] _buffer = new byte[8192];
        private int _position;
        private int _length;

        public DohBufferedReader(Stream stream)
        {
            _stream = stream;
        }

        private void Fill()
        {
            _position = 0;
            _length = _stream.Read(_buffer, 0, _buffer.Length);
            if (_length <= 0)
                throw new EndOfStreamException("The DoH endpoint closed the connection.");
        }

        private byte NextByte()
        {
            if (_position >= _length)
                Fill();
            return _buffer[_position++];
        }

        public void ReadExact(byte[] destination, int offset, int count)
        {
            while (count > 0)
            {
                if (_position >= _length)
                    Fill();
                var take = Math.Min(count, _length - _position);
                Array.Copy(_buffer, _position, destination, offset, take);
                _position += take;
                offset += take;
                count -= take;
            }
        }

        public string ReadLine(int maxLength)
        {
            var builder = new StringBuilder();
            while (true)
            {
                var value = NextByte();
                if (value == (byte)'\n')
                {
                    if (builder.Length > 0 && builder[builder.Length - 1] == '\r')
                        builder.Length--;
                    return builder.ToString();
                }
                if (builder.Length >= maxLength)
                    throw new IOException("The DoH endpoint returned an HTTP line that is too long.");
                builder.Append((char)value);
            }
        }

        public byte[] ReadToEnd(int maxBytes)
        {
            using (var result = new MemoryStream())
            {
                while (_position < _length)
                {
                    var available = Math.Min(_length - _position, maxBytes - (int)result.Length);
                    if (available <= 0)
                        throw new IOException("The DoH endpoint response is too large.");
                    result.Write(_buffer, _position, available);
                    _position += available;
                }

                var temp = new byte[4096];
                while (true)
                {
                    var read = _stream.Read(temp, 0, temp.Length);
                    if (read <= 0)
                        break;
                    if (result.Length + read > maxBytes)
                        throw new IOException("The DoH endpoint response is too large.");
                    result.Write(temp, 0, read);
                }
                return result.ToArray();
            }
        }
    }
}
