import Darwin
import Foundation
import Network

final class LocalSocks5Server {
    private static let maxHeldPackets = 800
    private static let bypassPorts: Set<UInt16> = [53, 80, 123, 443, 853, 1900, 5353, 8080, 8443]

    private struct HeldOutbound {
        let relay: UdpRelaySession
        let payload: Data
        let addrStorage: sockaddr_storage
        let addrLen: socklen_t
        let isIPv6: Bool
        let dstPort: UInt16
    }

    private struct HeldInbound {
        let relay: UdpRelaySession
        let packetBytes: Data
    }

    private var listenFd: Int32 = -1
    private(set) var port: UInt16 = 0
    private var running = false

    private let stateLock = NSLock()
    private let heldLock = NSLock()
    private var heldOutbound: [HeldOutbound] = []
    private var heldInbound: [HeldInbound] = []
    private var isFlushingOutbound = false
    private var burstDropInboundUntilMs: Int64 = 0

    private var activeRelays: [ObjectIdentifier: UdpRelaySession] = [:]
    private let relaysLock = NSLock()

    private let pathMonitor = NWPathMonitor()
    private var physicalIfIndex4: UInt32 = 0
    private var physicalIfIndex6: UInt32 = 0

    @PublishedLike var cachedLicensed: Bool = false
    @PublishedLike var cachedFreeze: Bool = false
    @PublishedLike var cachedTelekill: Bool = false
    @PublishedLike var cachedGhost: Bool = false
    @PublishedLike var ghostPulseActive: Bool = false
    private var ghostPulseTimer: DispatchSourceTimer?

    private let queue = DispatchQueue(label: "com.phucvn.fakelag.socks", attributes: .concurrent)

    func start() -> UInt16 {
        refreshPhysicalInterfaces()
        pathMonitor.pathUpdateHandler = { [weak self] path in
            self?.updatePhysicalInterfaces(from: path)
        }
        pathMonitor.start(queue: DispatchQueue.global(qos: .utility))

        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return 0 }

        var yes: Int32 = 1
        Darwin.setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
        Darwin.setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

        let bindRes = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindRes == 0 else {
            Darwin.close(fd)
            return 0
        }

        guard Darwin.listen(fd, 128) == 0 else {
            Darwin.close(fd)
            return 0
        }

        var boundAddr = sockaddr_in()
        var boundLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &boundAddr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.getsockname(fd, $0, &boundLen)
            }
        }

        listenFd = fd
        port = UInt16(bigEndian: boundAddr.sin_port)
        running = true
        reloadRuntimeFlags()

        queue.async { [weak self] in
            self?.acceptLoop()
        }

        return port
    }

    func stop() {
        running = false
        stopGhostPulse()
        clearHeldPackets()
        pathMonitor.cancel()

        if listenFd >= 0 {
            Darwin.close(listenFd)
            listenFd = -1
        }

        relaysLock.lock()
        let sessions = Array(activeRelays.values)
        activeRelays.removeAll()
        relaysLock.unlock()

        for session in sessions {
            session.close()
        }
    }

    func reloadRuntimeFlags() {
        let wasFreeze = cachedFreeze
        let wasTele = cachedTelekill
        let wasGhost = cachedGhost

        let lic = AppGroupConfig.isLicensed
        let freeze = lic && AppGroupConfig.isFreezeOn
        let tele = lic && AppGroupConfig.isTelekillOn
        let ghost = lic && AppGroupConfig.isGhostOn

        cachedLicensed = lic
        cachedFreeze = freeze
        cachedTelekill = tele
        cachedGhost = ghost

        if ghost && !freeze && !tele {
            startGhostPulseIfNeeded()
        } else {
            stopGhostPulse()
        }

        let turnedOff = (wasFreeze && !freeze) || (wasTele && !tele) || (wasGhost && !ghost)
        let shouldFlushOutbound = turnedOff && !(freeze || tele || (ghost && ghostPulseActive))
        let shouldFlushInbound = (wasFreeze && !freeze) || !(freeze)

        if !lic {
            clearHeldPackets()
            return
        }
        if shouldFlushOutbound {
            flushHeldOutboundBurst()
        }
        if shouldFlushInbound {
            flushHeldInbound()
        }
    }

    private func startGhostPulseIfNeeded() {
        stateLock.lock()
        defer { stateLock.unlock() }
        guard ghostPulseTimer == nil else { return }

        ghostPulseActive = true
        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .userInitiated))
        timer.schedule(deadline: .now() + .milliseconds(650))
        timer.setEventHandler { [weak self] in
            self?.stepGhostPulse()
        }
        ghostPulseTimer = timer
        timer.resume()
    }

    private func stopGhostPulse() {
        stateLock.lock()
        ghostPulseTimer?.cancel()
        ghostPulseTimer = nil
        ghostPulseActive = false
        stateLock.unlock()
    }

    private func stepGhostPulse() {
        guard running, cachedLicensed, cachedGhost else {
            stopGhostPulse()
            return
        }
        if cachedFreeze || cachedTelekill {
            ghostPulseActive = true
            scheduleNextGhostStep(ms: 250)
            return
        }
        let wasHold = ghostPulseActive
        let nextHold = !wasHold
        ghostPulseActive = nextHold
        if wasHold && !nextHold {
            flushHeldOutboundBurst()
            flushHeldInbound()
        }
        scheduleNextGhostStep(ms: nextHold ? 650 : 180)
    }

    private func scheduleNextGhostStep(ms: Int) {
        stateLock.lock()
        ghostPulseTimer?.cancel()
        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .userInitiated))
        timer.schedule(deadline: .now() + .milliseconds(ms))
        timer.setEventHandler { [weak self] in
            self?.stepGhostPulse()
        }
        ghostPulseTimer = timer
        stateLock.unlock()
        timer.resume()
    }

    private func shouldBufferOutbound() -> Bool {
        if !cachedLicensed { return false }
        return cachedFreeze || cachedTelekill || (cachedGhost && ghostPulseActive)
    }

    private func shouldHoldOutboundUdp(dstPort: UInt16, payloadLen: Int) -> Bool {
        if !shouldBufferOutbound() { return false }
        if dstPort < 10000 || Self.bypassPorts.contains(dstPort) { return false }
        if cachedFreeze { return payloadLen >= 24 }
        if cachedTelekill { return payloadLen >= 40 }
        if cachedGhost { return (45...68).contains(payloadLen) }
        return false
    }

    private func shouldHoldInboundUdp(srcPort: UInt16, payloadLen: Int) -> Bool {
        if !cachedLicensed || !cachedFreeze { return false }
        if srcPort < 10000 || Self.bypassPorts.contains(srcPort) { return false }
        return payloadLen >= 24
    }

    private func shouldDropInboundCorrection(srcPort: UInt16, payloadLen: Int) -> Bool {
        if !cachedLicensed { return false }
        if srcPort < 10000 || Self.bypassPorts.contains(srcPort) { return false }
        let nowMs = Int64(Date().timeIntervalSince1970 * 1000)
        return nowMs < burstDropInboundUntilMs && (24...90).contains(payloadLen)
    }

    func flushHeldOutboundBurst() {
        heldLock.lock()
        if heldOutbound.isEmpty || isFlushingOutbound {
            heldLock.unlock()
            return
        }
        isFlushingOutbound = true
        heldLock.unlock()

        queue.async { [weak self] in
            guard let self = self else { return }
            defer {
                self.heldLock.lock()
                self.isFlushingOutbound = false
                self.heldLock.unlock()
            }

            while self.running {
                self.heldLock.lock()
                if self.heldOutbound.isEmpty || self.shouldBufferOutbound() {
                    self.heldLock.unlock()
                    return
                }
                let chunk = self.heldOutbound
                self.heldOutbound.removeAll(keepingCapacity: true)
                self.heldLock.unlock()

                let delayMs: Int64 = chunk.count > 60 ? 4 : 6
                let nowMs = Int64(Date().timeIntervalSince1970 * 1000)
                self.burstDropInboundUntilMs = nowMs + Int64(chunk.count) * delayMs + 400

                for pkt in chunk {
                    if !self.running { return }
                    pkt.relay.sendOutbound(
                        payload: pkt.payload,
                        addrStorage: pkt.addrStorage,
                        addrLen: pkt.addrLen,
                        isIPv6: pkt.isIPv6
                    )
                    usleep(useconds_t(delayMs * 1000))
                }
            }
        }
    }

    func flushHeldInbound() {
        heldLock.lock()
        if heldInbound.isEmpty {
            heldLock.unlock()
            return
        }
        let slice = Array(heldInbound.suffix(24))
        heldInbound.removeAll(keepingCapacity: true)
        heldLock.unlock()

        queue.async { [weak self] in
            guard let self = self else { return }
            for pkt in slice {
                if !self.running { break }
                pkt.relay.sendToRelayClient(wrapped: pkt.packetBytes)
            }
        }
    }

    func clearHeldPackets() {
        heldLock.lock()
        heldOutbound.removeAll()
        heldInbound.removeAll()
        heldLock.unlock()
    }

    // MARK: - Interface Binding (prevent routing loop back into utun)

    private func updatePhysicalInterfaces(from path: NWPath) {
        let iface = path.availableInterfaces.first {
            $0.type == .wifi || $0.type == .cellular || $0.type == .wiredEthernet
        }
        if let iface = iface {
            let idx = UInt32(iface.index)
            physicalIfIndex4 = idx
            physicalIfIndex6 = idx
        } else {
            refreshPhysicalInterfaces()
        }
    }

    private func refreshPhysicalInterfaces() {
        var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
        guard Darwin.getifaddrs(&ifaddrPtr) == 0, let first = ifaddrPtr else { return }
        defer { Darwin.freeifaddrs(first) }

        var candidate4: UInt32 = 0
        var candidate6: UInt32 = 0

        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let current = ptr {
            let flags = Int32(current.pointee.ifa_flags)
            let isUp = (flags & (IFF_UP | IFF_RUNNING)) == (IFF_UP | IFF_RUNNING)
            let isLoopback = (flags & IFF_LOOPBACK) != 0
            let name = String(cString: current.pointee.ifa_name)
            let isPhysical = (name.hasPrefix("en") || name.hasPrefix("pdp_ip")) && !name.hasPrefix("utun") && !name.hasPrefix("ipsec")

            if isUp && !isLoopback && isPhysical, let sa = current.pointee.ifa_addr {
                let idx = Darwin.if_nametoindex(current.pointee.ifa_name)
                if sa.pointee.sa_family == UInt8(AF_INET) {
                    if candidate4 == 0 || name == "en0" {
                        candidate4 = idx
                    }
                } else if sa.pointee.sa_family == UInt8(AF_INET6) {
                    if candidate6 == 0 || name == "en0" {
                        candidate6 = idx
                    }
                }
            }
            ptr = current.pointee.ifa_next
        }

        if candidate4 != 0 { physicalIfIndex4 = candidate4 }
        if candidate6 != 0 { physicalIfIndex6 = candidate6 }
    }

    private func bindSocketToPhysicalInterface(fd: Int32, isIPv6: Bool) {
        if physicalIfIndex4 == 0 && physicalIfIndex6 == 0 {
            refreshPhysicalInterfaces()
        }
        if isIPv6 {
            var idx = physicalIfIndex6 != 0 ? physicalIfIndex6 : physicalIfIndex4
            if idx != 0 {
                _ = Darwin.setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &idx, socklen_t(MemoryLayout<UInt32>.size))
            }
        } else {
            var idx = physicalIfIndex4 != 0 ? physicalIfIndex4 : physicalIfIndex6
            if idx != 0 {
                _ = Darwin.setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &idx, socklen_t(MemoryLayout<UInt32>.size))
            }
        }
    }

    // MARK: - SOCKS5 Accept & Handshake

    private func acceptLoop() {
        while running && listenFd >= 0 {
            var clientAddr = sockaddr_in()
            var clientLen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let clientFd = withUnsafeMutablePointer(to: &clientAddr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.accept(listenFd, $0, &clientLen)
                }
            }
            if clientFd < 0 {
                if !running { break }
                usleep(1000)
                continue
            }
            var yes: Int32 = 1
            Darwin.setsockopt(clientFd, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size))
            Darwin.setsockopt(clientFd, IPPROTO_TCP, TCP_NODELAY, &yes, socklen_t(MemoryLayout<Int32>.size))

            queue.async { [weak self] in
                self?.handleClient(clientFd: clientFd)
            }
        }
    }

    private func readExact(fd: Int32, count: Int) -> [UInt8]? {
        var buf = [UInt8](repeating: 0, count: count)
        var offset = 0
        while offset < count {
            let n = buf.withUnsafeMutableBytes { ptr in
                Darwin.recv(fd, ptr.baseAddress!.advanced(by: offset), count - offset, 0)
            }
            if n <= 0 { return nil }
            offset += n
        }
        return buf
    }

    private func writeAll(fd: Int32, bytes: [UInt8]) -> Bool {
        var offset = 0
        while offset < bytes.count {
            let n = bytes.withUnsafeBytes { ptr in
                Darwin.send(fd, ptr.baseAddress!.advanced(by: offset), bytes.count - offset, 0)
            }
            if n <= 0 { return false }
            offset += n
        }
        return true
    }

    private func handleClient(clientFd: Int32) {
        guard let greeting = readExact(fd: clientFd, count: 2), greeting[0] == 0x05 else {
            Darwin.close(clientFd)
            return
        }
        let nMethods = Int(greeting[1])
        if nMethods > 0, readExact(fd: clientFd, count: nMethods) == nil {
            Darwin.close(clientFd)
            return
        }
        guard writeAll(fd: clientFd, bytes: [0x05, 0x00]) else {
            Darwin.close(clientFd)
            return
        }

        guard let header = readExact(fd: clientFd, count: 4), header[0] == 0x05 else {
            Darwin.close(clientFd)
            return
        }
        let cmd = header[1]
        let atyp = header[3]

        var hostString = ""
        var rawAddrBytes: [UInt8] = []

        switch atyp {
        case 0x01:
            guard let addr = readExact(fd: clientFd, count: 4) else {
                Darwin.close(clientFd)
                return
            }
            rawAddrBytes = addr
            hostString = addr.map { String($0) }.joined(separator: ".")
        case 0x03:
            guard let lenArr = readExact(fd: clientFd, count: 1),
                  let domainBytes = readExact(fd: clientFd, count: Int(lenArr[0])),
                  let str = String(bytes: domainBytes, encoding: .utf8) else {
                Darwin.close(clientFd)
                return
            }
            hostString = str
        case 0x04:
            guard let addr = readExact(fd: clientFd, count: 16) else {
                Darwin.close(clientFd)
                return
            }
            rawAddrBytes = addr
        default:
            _ = writeAll(fd: clientFd, bytes: [0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            Darwin.close(clientFd)
            return
        }

        guard let portBytes = readExact(fd: clientFd, count: 2) else {
            Darwin.close(clientFd)
            return
        }
        let dstPort = (UInt16(portBytes[0]) << 8) | UInt16(portBytes[1])

        switch cmd {
        case 0x01:
            handleTcpConnect(clientFd: clientFd, atyp: atyp, rawAddr: rawAddrBytes, host: hostString, port: dstPort)
        case 0x03:
            handleUdpAssociate(clientFd: clientFd)
        default:
            _ = writeAll(fd: clientFd, bytes: [0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            Darwin.close(clientFd)
        }
    }

    private func resolveSockAddr(atyp: UInt8, rawAddr: [UInt8], host: String, port: UInt16) -> (sockaddr_storage, socklen_t, Bool)? {
        var storage = sockaddr_storage()
        if atyp == 0x01 && rawAddr.count == 4 {
            var sin = sockaddr_in()
            sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            sin.sin_family = sa_family_t(AF_INET)
            sin.sin_port = port.bigEndian
            _ = rawAddr.withUnsafeBytes { ptr in
                memcpy(&sin.sin_addr, ptr.baseAddress!, 4)
            }
            memcpy(&storage, &sin, MemoryLayout<sockaddr_in>.size)
            return (storage, socklen_t(MemoryLayout<sockaddr_in>.size), false)
        }
        if atyp == 0x04 && rawAddr.count == 16 {
            var sin6 = sockaddr_in6()
            sin6.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
            sin6.sin6_family = sa_family_t(AF_INET6)
            sin6.sin6_port = port.bigEndian
            _ = rawAddr.withUnsafeBytes { ptr in
                memcpy(&sin6.sin6_addr, ptr.baseAddress!, 16)
            }
            memcpy(&storage, &sin6, MemoryLayout<sockaddr_in6>.size)
            return (storage, socklen_t(MemoryLayout<sockaddr_in6>.size), true)
        }

        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM
        var resPtr: UnsafeMutablePointer<addrinfo>?
        let status = Darwin.getaddrinfo(host, String(port), &hints, &resPtr)
        guard status == 0, let first = resPtr else { return nil }
        defer { Darwin.freeaddrinfo(first) }

        var chosen = first
        var iter: UnsafeMutablePointer<addrinfo>? = first
        while let cur = iter {
            if cur.pointee.ai_family == AF_INET {
                chosen = cur
                break
            }
            iter = cur.pointee.ai_next
        }
        let len = chosen.pointee.ai_addrlen
        guard let addr = chosen.pointee.ai_addr, len <= socklen_t(MemoryLayout<sockaddr_storage>.size) else {
            return nil
        }
        memcpy(&storage, addr, Int(len))
        return (storage, len, chosen.pointee.ai_family == AF_INET6)
    }

    private func handleTcpConnect(clientFd: Int32, atyp: UInt8, rawAddr: [UInt8], host: String, port: UInt16) {
        guard let (addrStorage, addrLen, isIPv6) = resolveSockAddr(atyp: atyp, rawAddr: rawAddr, host: host, port: port) else {
            _ = writeAll(fd: clientFd, bytes: [0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            Darwin.close(clientFd)
            return
        }

        let remoteFd = Darwin.socket(isIPv6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0)
        guard remoteFd >= 0 else {
            _ = writeAll(fd: clientFd, bytes: [0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            Darwin.close(clientFd)
            return
        }

        var yes: Int32 = 1
        Darwin.setsockopt(remoteFd, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size))
        Darwin.setsockopt(remoteFd, IPPROTO_TCP, TCP_NODELAY, &yes, socklen_t(MemoryLayout<Int32>.size))
        bindSocketToPhysicalInterface(fd: remoteFd, isIPv6: isIPv6)

        var mutableStorage = addrStorage
        let connectRes = withUnsafePointer(to: &mutableStorage) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(remoteFd, $0, addrLen)
            }
        }
        guard connectRes == 0 else {
            _ = writeAll(fd: clientFd, bytes: [0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            Darwin.close(remoteFd)
            Darwin.close(clientFd)
            return
        }

        guard writeAll(fd: clientFd, bytes: [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]) else {
            Darwin.close(remoteFd)
            Darwin.close(clientFd)
            return
        }

        let group = DispatchGroup()
        group.enter()
        queue.async { [weak self] in
            self?.pipeFd(src: clientFd, dst: remoteFd)
            Darwin.shutdown(remoteFd, SHUT_WR)
            group.leave()
        }

        pipeFd(src: remoteFd, dst: clientFd)
        Darwin.shutdown(clientFd, SHUT_WR)
        _ = group.wait(timeout: .now() + 1.5)

        Darwin.close(remoteFd)
        Darwin.close(clientFd)
    }

    private func pipeFd(src: Int32, dst: Int32) {
        var buf = [UInt8](repeating: 0, count: 16384)
        while running {
            let n = buf.withUnsafeMutableBytes { ptr in
                Darwin.recv(src, ptr.baseAddress!, ptr.count, 0)
            }
            if n <= 0 { break }
            var offset = 0
            while offset < n {
                let sent = buf.withUnsafeBytes { ptr in
                    Darwin.send(dst, ptr.baseAddress!.advanced(by: offset), n - offset, 0)
                }
                if sent <= 0 { return }
                offset += sent
            }
        }
    }

    // MARK: - UDP Associate

    private func handleUdpAssociate(clientFd: Int32) {
        let relayFd = Darwin.socket(AF_INET, SOCK_DGRAM, 0)
        guard relayFd >= 0 else {
            _ = writeAll(fd: clientFd, bytes: [0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            Darwin.close(clientFd)
            return
        }

        var localBind = sockaddr_in()
        localBind.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        localBind.sin_family = sa_family_t(AF_INET)
        localBind.sin_port = 0
        localBind.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

        let bRes = withUnsafePointer(to: &localBind) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(relayFd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bRes == 0 else {
            Darwin.close(relayFd)
            _ = writeAll(fd: clientFd, bytes: [0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            Darwin.close(clientFd)
            return
        }

        var boundAddr = sockaddr_in()
        var boundLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &boundAddr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.getsockname(relayFd, $0, &boundLen)
            }
        }
        let rPort = UInt16(bigEndian: boundAddr.sin_port)

        let outFd4 = Darwin.socket(AF_INET, SOCK_DGRAM, 0)
        let outFd6 = Darwin.socket(AF_INET6, SOCK_DGRAM, 0)
        guard outFd4 >= 0 else {
            if outFd6 >= 0 { Darwin.close(outFd6) }
            Darwin.close(relayFd)
            _ = writeAll(fd: clientFd, bytes: [0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            Darwin.close(clientFd)
            return
        }

        bindSocketToPhysicalInterface(fd: outFd4, isIPv6: false)
        if outFd6 >= 0 {
            bindSocketToPhysicalInterface(fd: outFd6, isIPv6: true)
        }

        let reply: [UInt8] = [
            0x05, 0x00, 0x00, 0x01,
            127, 0, 0, 1,
            UInt8((rPort >> 8) & 0xFF),
            UInt8(rPort & 0xFF)
        ]
        guard writeAll(fd: clientFd, bytes: reply) else {
            Darwin.close(relayFd)
            Darwin.close(outFd4)
            if outFd6 >= 0 { Darwin.close(outFd6) }
            Darwin.close(clientFd)
            return
        }

        let session = UdpRelaySession(owner: self, relayFd: relayFd, outFd4: outFd4, outFd6: outFd6)
        relaysLock.lock()
        activeRelays[ObjectIdentifier(session)] = session
        relaysLock.unlock()

        session.start()

        var tmp = [UInt8](repeating: 0, count: 64)
        while running && !session.isClosed {
            let n = tmp.withUnsafeMutableBytes { ptr in
                Darwin.recv(clientFd, ptr.baseAddress!, ptr.count, 0)
            }
            if n <= 0 { break }
        }
        session.close()
        Darwin.close(clientFd)
    }

    private func wrapSocks5Udp(srcAddr: sockaddr_storage, payload: Data) -> Data {
        var out = Data([0x00, 0x00, 0x00])
        var copy = srcAddr
        if Int32(copy.ss_family) == AF_INET {
            let sin = withUnsafePointer(to: &copy) {
                $0.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
            }
            out.append(0x01)
            var rawIp = sin.sin_addr
            withUnsafeBytes(of: &rawIp) { out.append(contentsOf: $0) }
            var portBE = sin.sin_port
            withUnsafeBytes(of: &portBE) { out.append(contentsOf: $0) }
        } else {
            let sin6 = withUnsafePointer(to: &copy) {
                $0.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee }
            }
            out.append(0x04)
            var rawIp6 = sin6.sin6_addr
            withUnsafeBytes(of: &rawIp6) { out.append(contentsOf: $0) }
            var portBE = sin6.sin6_port
            withUnsafeBytes(of: &portBE) { out.append(contentsOf: $0) }
        }
        out.append(payload)
        return out
    }

    private final class UdpRelaySession {
        weak var owner: LocalSocks5Server?
        let relayFd: Int32
        let outFd4: Int32
        let outFd6: Int32

        private let lock = NSLock()
        private(set) var isClosed = false
        private var clientAddr: sockaddr_storage?
        private var clientAddrLen: socklen_t = 0

        init(owner: LocalSocks5Server, relayFd: Int32, outFd4: Int32, outFd6: Int32) {
            self.owner = owner
            self.relayFd = relayFd
            self.outFd4 = outFd4
            self.outFd6 = outFd6
        }

        func start() {
            guard let owner = owner else { return }

            owner.queue.async { [weak self] in
                self?.readFromRelayClientLoop()
            }
            owner.queue.async { [weak self] in
                self?.readFromRemoteLoop(fd: self?.outFd4 ?? -1)
            }
            if outFd6 >= 0 {
                owner.queue.async { [weak self] in
                    self?.readFromRemoteLoop(fd: self?.outFd6 ?? -1)
                }
            }
        }

        private func readFromRelayClientLoop() {
            var buf = [UInt8](repeating: 0, count: 65535)
            while let owner = owner, owner.running && !isClosed {
                var src = sockaddr_storage()
                var srcLen = socklen_t(MemoryLayout<sockaddr_storage>.size)
                let n = buf.withUnsafeMutableBytes { ptr in
                    withUnsafeMutablePointer(to: &src) { saPtr in
                        saPtr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                            Darwin.recvfrom(relayFd, ptr.baseAddress!, ptr.count, 0, $0, &srcLen)
                        }
                    }
                }
                if n <= 0 { break }

                lock.lock()
                if clientAddr == nil {
                    clientAddr = src
                    clientAddrLen = srcLen
                }
                lock.unlock()

                parseAndForwardOutbound(data: buf, length: n)
            }
            close()
        }

        private func readFromRemoteLoop(fd: Int32) {
            guard fd >= 0 else { return }
            var buf = [UInt8](repeating: 0, count: 65535)
            while let owner = owner, owner.running && !isClosed {
                var src = sockaddr_storage()
                var srcLen = socklen_t(MemoryLayout<sockaddr_storage>.size)
                let n = buf.withUnsafeMutableBytes { ptr in
                    withUnsafeMutablePointer(to: &src) { saPtr in
                        saPtr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                            Darwin.recvfrom(fd, ptr.baseAddress!, ptr.count, 0, $0, &srcLen)
                        }
                    }
                }
                if n <= 0 { break }

                let srcPort: UInt16
                if Int32(src.ss_family) == AF_INET {
                    let sin = withUnsafePointer(to: &src) {
                        $0.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
                    }
                    srcPort = UInt16(bigEndian: sin.sin_port)
                } else {
                    let sin6 = withUnsafePointer(to: &src) {
                        $0.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee }
                    }
                    srcPort = UInt16(bigEndian: sin6.sin6_port)
                }

                if owner.shouldDropInboundCorrection(srcPort: srcPort, payloadLen: n) {
                    continue
                }

                let payload = Data(buf[0..<n])
                let wrapped = owner.wrapSocks5Udp(srcAddr: src, payload: payload)

                if owner.shouldHoldInboundUdp(srcPort: srcPort, payloadLen: n) {
                    owner.heldLock.lock()
                    if owner.heldInbound.count >= LocalSocks5Server.maxHeldPackets {
                        owner.heldInbound.removeFirst()
                    }
                    owner.heldInbound.append(HeldInbound(relay: self, packetBytes: wrapped))
                    owner.heldLock.unlock()
                } else {
                    sendToRelayClient(wrapped: wrapped)
                }
            }
        }

        private func parseAndForwardOutbound(data: [UInt8], length: Int) {
            guard length >= 10, let owner = owner else { return }
            let frag = data[2]
            if frag != 0 { return }
            let atyp = data[3]
            var idx = 4

            var rawAddr: [UInt8] = []
            var domainHost = ""

            switch atyp {
            case 0x01:
                guard length >= idx + 6 else { return }
                rawAddr = Array(data[idx..<(idx + 4)])
                idx += 4
            case 0x04:
                guard length >= idx + 18 else { return }
                rawAddr = Array(data[idx..<(idx + 16)])
                idx += 16
            case 0x03:
                guard length >= idx + 1 else { return }
                let dlen = Int(data[idx])
                idx += 1
                guard length >= idx + dlen + 2,
                      let host = String(bytes: data[idx..<(idx + dlen)], encoding: .utf8) else { return }
                domainHost = host
                idx += dlen
            default:
                return
            }

            let dstPort = (UInt16(data[idx]) << 8) | UInt16(data[idx + 1])
            idx += 2
            let payloadLen = length - idx
            let payload = Data(data[idx..<length])

            guard let (addrStorage, addrLen, isIPv6) = owner.resolveSockAddr(
                atyp: atyp,
                rawAddr: rawAddr,
                host: domainHost,
                port: dstPort
            ) else {
                return
            }

            if owner.shouldHoldOutboundUdp(dstPort: dstPort, payloadLen: payloadLen) {
                owner.heldLock.lock()
                if owner.heldOutbound.count >= LocalSocks5Server.maxHeldPackets {
                    owner.heldOutbound.removeFirst()
                }
                owner.heldOutbound.append(
                    HeldOutbound(
                        relay: self,
                        payload: payload,
                        addrStorage: addrStorage,
                        addrLen: addrLen,
                        isIPv6: isIPv6,
                        dstPort: dstPort
                    )
                )
                owner.heldLock.unlock()
                return
            }

            if dstPort >= 10000 && !LocalSocks5Server.bypassPorts.contains(dstPort) && payloadLen >= 40 {
                owner.heldLock.lock()
                if owner.isFlushingOutbound {
                    if owner.heldOutbound.count < LocalSocks5Server.maxHeldPackets {
                        owner.heldOutbound.append(
                            HeldOutbound(
                                relay: self,
                                payload: payload,
                                addrStorage: addrStorage,
                                addrLen: addrLen,
                                isIPv6: isIPv6,
                                dstPort: dstPort
                            )
                        )
                    }
                    owner.heldLock.unlock()
                    return
                }
                owner.heldLock.unlock()
            }

            sendOutbound(payload: payload, addrStorage: addrStorage, addrLen: addrLen, isIPv6: isIPv6)
        }

        func sendOutbound(payload: Data, addrStorage: sockaddr_storage, addrLen: socklen_t, isIPv6: Bool) {
            guard !isClosed else { return }
            let targetFd = (isIPv6 && outFd6 >= 0) ? outFd6 : outFd4
            var mutableAddr = addrStorage
            _ = payload.withUnsafeBytes { ptr in
                withUnsafePointer(to: &mutableAddr) { saPtr in
                    saPtr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        Darwin.sendto(targetFd, ptr.baseAddress, payload.count, 0, $0, addrLen)
                    }
                }
            }
        }

        func sendToRelayClient(wrapped: Data) {
            lock.lock()
            let target = clientAddr
            let targetLen = clientAddrLen
            let closedNow = isClosed
            lock.unlock()
            guard !closedNow, var addr = target else { return }

            _ = wrapped.withUnsafeBytes { ptr in
                withUnsafePointer(to: &addr) { saPtr in
                    saPtr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        Darwin.sendto(relayFd, ptr.baseAddress, wrapped.count, 0, $0, targetLen)
                    }
                }
            }
        }

        func close() {
            lock.lock()
            if isClosed {
                lock.unlock()
                return
            }
            isClosed = true
            lock.unlock()

            Darwin.close(relayFd)
            Darwin.close(outFd4)
            if outFd6 >= 0 { Darwin.close(outFd6) }

            if let owner = owner {
                owner.relaysLock.lock()
                owner.activeRelays.removeValue(forKey: ObjectIdentifier(self))
                owner.relaysLock.unlock()
            }
        }
    }
}

@propertyWrapper
final class PublishedLike<Value> {
    private let lock = NSLock()
    private var storage: Value

    init(wrappedValue: Value) {
        self.storage = wrappedValue
    }

    var wrappedValue: Value {
        get {
            lock.lock()
            defer { lock.unlock() }
            return storage
        }
        set {
            lock.lock()
            storage = newValue
            lock.unlock()
        }
    }
}
