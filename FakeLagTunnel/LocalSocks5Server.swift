import Darwin
import Foundation
import Network

final class LocalSocks5Server {
    private static let maxHeldPackets = 800
    private static let maxUdpPeersPerSession = 96
    private static let bypassPorts: Set<UInt16> = [53, 80, 123, 443, 853, 1900, 5353, 8080, 8443]

    private struct HeldOutbound {
        weak var relay: UdpRelaySession?
        let peer: UdpPeer
        let key: UdpPeerKey
        let payload: Data
        let dstPort: UInt16
    }

    private struct HeldInbound {
        let relay: UdpRelaySession
        let packetBytes: Data
    }

    private struct UdpPeerKey: Hashable {
        let atyp: UInt8
        let addrBytes: [UInt8]
        let host: String
        let port: UInt16
    }

    private var listenFd: Int32 = -1
    private var diagListenFd: Int32 = -1
    private(set) var port: UInt16 = 0
    private var running = false
    var diagProvider: (() -> Data)?

    private let stateLock = NSLock()
    private var cachedConfig: FakeLagEngineConfig = AppGroupConfig.engineConfig
    private var cachedBypassPorts: Set<UInt16> = AppGroupConfig.engineConfig.bypassPortSet
    private let heldLock = NSLock()
    private var heldOutbound: [HeldOutbound] = []
    private var heldInbound: [HeldInbound] = []
    private var isFlushingOutbound = false
    private var isGhostOnlyFlush = false
    private var burstDropInboundUntilMs: Int64 = 0

    private var activeRelays: [ObjectIdentifier: UdpRelaySession] = [:]
    private var activeTcpSessions: [ObjectIdentifier: TcpRelaySession] = [:]
    private let relaysLock = NSLock()

    @PublishedLike var cachedLicensed: Bool = false
    @PublishedLike var cachedFreeze: Bool = false
    @PublishedLike var cachedTelekill: Bool = false
    @PublishedLike var cachedGhost: Bool = false
    @PublishedLike var ghostPulseActive: Bool = false
    private var ghostPulseTimer: DispatchSourceTimer?

    private let queue = DispatchQueue(label: "com.phucvn.fakelag.socks", attributes: .concurrent)
    private let ioQueue = DispatchQueue(label: "com.phucvn.fakelag.io")
    private let nwQueue = DispatchQueue(label: "com.phucvn.fakelag.nw")

    private let diagLock = NSLock()
    private var tcpTotalCount: Int64 = 0
    private var tcpReadyCount: Int64 = 0
    private var tcpWaitCount: Int64 = 0
    private var tcpFailCount: Int64 = 0
    private var lastTcpError: String = ""
    private var udpPeersCreatedCount: Int64 = 0
    private var udpDnsOutCount: Int64 = 0
    private var udpDnsInCount: Int64 = 0
    private var udpOtherOutCount: Int64 = 0
    private var udpOtherInCount: Int64 = 0
    private var udpWaitCount: Int64 = 0
    private var udpFailCount: Int64 = 0
    private var lastUdpError: String = ""
    private var capFreezeCount: Int64 = 0
    private var capTeleCount: Int64 = 0
    private var capGhostCount: Int64 = 0
    private var flushedOutCount: Int64 = 0
    private var droppedInCount: Int64 = 0
    private var lastGamePort: UInt16 = 0
    private var lastGameLen: Int = 0
    private var socksAcceptCount: Int64 = 0
    private var socksAcceptErrCount: Int64 = 0
    private var socksHandshakeFailCount: Int64 = 0

    func diagDictionary() -> [String: Any] {
        let (cfg, _) = currentConfigSnapshot()
        heldLock.lock()
        let heldOutLen = heldOutbound.count
        let heldInLen = heldInbound.count
        heldLock.unlock()

        diagLock.lock()
        let out: [String: Any] = [
            "socksPort": Int(port),
            "socksRunning": running,
            "tcpTotal": tcpTotalCount,
            "tcpReady": tcpReadyCount,
            "tcpWait": tcpWaitCount,
            "tcpFail": tcpFailCount,
            "lastTcpErr": lastTcpError,
            "udpPeers": udpPeersCreatedCount,
            "udpDnsOut": udpDnsOutCount,
            "udpDnsIn": udpDnsInCount,
            "udpOtherOut": udpOtherOutCount,
            "udpOtherIn": udpOtherInCount,
            "udpWait": udpWaitCount,
            "udpFail": udpFailCount,
            "lastUdpErr": lastUdpError,
            "modeLic": cachedLicensed,
            "modeFreeze": cachedFreeze,
            "modeTele": cachedTelekill,
            "modeGhost": cachedGhost,
            "ghostPulse": ghostPulseActive,
            "otaVer": cfg.configVersion,
            "heldOut": heldOutLen,
            "heldIn": heldInLen,
            "capFreeze": capFreezeCount,
            "capTele": capTeleCount,
            "capGhost": capGhostCount,
            "flushedOut": flushedOutCount,
            "droppedIn": droppedInCount,
            "lastGamePort": Int(lastGamePort),
            "lastGameLen": lastGameLen,
            "socksAccepts": socksAcceptCount,
            "socksAcceptErrs": socksAcceptErrCount,
            "socksFail": socksHandshakeFailCount
        ]
        diagLock.unlock()
        return out
    }

    private func recordTcpAttempt() {
        diagLock.lock()
        tcpTotalCount += 1
        diagLock.unlock()
    }

    private func recordTcpReady() {
        diagLock.lock()
        tcpReadyCount += 1
        diagLock.unlock()
    }

    private func recordTcpWait(_ error: NWError) {
        diagLock.lock()
        tcpWaitCount += 1
        lastTcpError = "wait:\(error)"
        diagLock.unlock()
    }

    private func recordTcpFail(_ error: NWError) {
        diagLock.lock()
        tcpFailCount += 1
        lastTcpError = "fail:\(error)"
        diagLock.unlock()
    }

    private func recordUdpPeerCreated() {
        diagLock.lock()
        udpPeersCreatedCount += 1
        diagLock.unlock()
    }

    private func recordUdpOutbound(port: UInt16) {
        diagLock.lock()
        if port == 53 || port == 853 {
            udpDnsOutCount += 1
        } else {
            udpOtherOutCount += 1
        }
        diagLock.unlock()
    }

    private func recordUdpInbound(port: UInt16) {
        diagLock.lock()
        if port == 53 || port == 853 {
            udpDnsInCount += 1
        } else {
            udpOtherInCount += 1
        }
        diagLock.unlock()
    }

    private func recordUdpWait(_ error: NWError) {
        diagLock.lock()
        udpWaitCount += 1
        lastUdpError = "wait:\(error)"
        diagLock.unlock()
    }

    private func recordUdpFail(_ error: NWError) {
        diagLock.lock()
        udpFailCount += 1
        lastUdpError = "fail:\(error)"
        diagLock.unlock()
    }

    private func recordGameUdpSample(port: UInt16, payloadLen: Int) {
        diagLock.lock()
        lastGamePort = port
        lastGameLen = payloadLen
        diagLock.unlock()
    }

    private func recordCapturedOutbound(freeze: Bool, tele: Bool, ghost: Bool) {
        diagLock.lock()
        if freeze { capFreezeCount += 1 }
        else if tele { capTeleCount += 1 }
        else if ghost { capGhostCount += 1 }
        diagLock.unlock()
    }

    private func recordFlushedOutbound(count: Int) {
        diagLock.lock()
        flushedOutCount += Int64(count)
        diagLock.unlock()
    }

    private func recordDroppedInbound() {
        diagLock.lock()
        droppedInCount += 1
        diagLock.unlock()
    }

    func start() -> UInt16 {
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

        startDiagHttpServer()

        let acceptThread = Thread { [weak self] in
            self?.acceptLoop()
        }
        acceptThread.name = "com.phucvn.fakelag.accept"
        acceptThread.start()

        return port
    }

    private func startDiagHttpServer() {
        let dfd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard dfd >= 0 else { return }
        var yes: Int32 = 1
        Darwin.setsockopt(dfd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
        Darwin.setsockopt(dfd, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = UInt16(49205).bigEndian
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

        let bRes = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(dfd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bRes == 0, Darwin.listen(dfd, 8) == 0 else {
            Darwin.close(dfd)
            return
        }
        diagListenFd = dfd
        let diagThread = Thread { [weak self] in
            self?.diagAcceptLoop()
        }
        diagThread.name = "com.phucvn.fakelag.diagAccept"
        diagThread.start()
    }

    private func diagAcceptLoop() {
        while running && diagListenFd >= 0 {
            var cAddr = sockaddr_in()
            var cLen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let cfd = withUnsafeMutablePointer(to: &cAddr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.accept(diagListenFd, $0, &cLen)
                }
            }
            if cfd < 0 {
                if !running { break }
                usleep(2000)
                continue
            }
            var yes: Int32 = 1
            Darwin.setsockopt(cfd, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size))
            var tv = timeval(tv_sec: 1, tv_usec: 0)
            Darwin.setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
            var reqBuf = [UInt8](repeating: 0, count: 512)
            _ = reqBuf.withUnsafeMutableBytes { ptr in
                Darwin.recv(cfd, ptr.baseAddress!, ptr.count, 0)
            }
            let body = diagProvider?()
                ?? (try? JSONSerialization.data(withJSONObject: diagDictionary(), options: []))
                ?? Data("{}".utf8)
            let header = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: \(body.count)\r\nConnection: close\r\n\r\n"
            _ = writeData(fd: cfd, data: Data(header.utf8))
            _ = writeData(fd: cfd, data: body)
            Darwin.close(cfd)
        }
    }

    func stop() {
        running = false
        stopGhostPulse()
        clearHeldPackets()

        if listenFd >= 0 {
            Darwin.close(listenFd)
            listenFd = -1
        }
        if diagListenFd >= 0 {
            Darwin.close(diagListenFd)
            diagListenFd = -1
        }

        relaysLock.lock()
        let sessions = Array(activeRelays.values)
        let tcpSessions = Array(activeTcpSessions.values)
        activeRelays.removeAll()
        activeTcpSessions.removeAll()
        relaysLock.unlock()

        for session in sessions {
            session.close()
        }
        for tcp in tcpSessions {
            tcp.close()
        }
    }

    private func currentConfigSnapshot() -> (FakeLagEngineConfig, Set<UInt16>) {
        stateLock.lock()
        let snap = (cachedConfig, cachedBypassPorts)
        stateLock.unlock()
        return snap
    }

    func reloadEngineConfigOnly() {
        let cfg = AppGroupConfig.engineConfig
        stateLock.lock()
        cachedConfig = cfg
        cachedBypassPorts = cfg.bypassPortSet
        stateLock.unlock()
    }

    func applyEngineConfigOverride(_ cfg: FakeLagEngineConfig) {
        stateLock.lock()
        cachedConfig = cfg
        cachedBypassPorts = cfg.bypassPortSet
        stateLock.unlock()
    }

    func reloadRuntimeFlags() {
        reloadEngineConfigOnly()
        applyRuntimeFlags(
            licensed: AppGroupConfig.isLicensed,
            freeze: AppGroupConfig.isFreezeOn,
            tele: AppGroupConfig.isTelekillOn,
            ghost: AppGroupConfig.isGhostOn
        )
    }

    func applyRuntimeFlags(licensed: Bool, freeze rawFreeze: Bool, tele rawTele: Bool, ghost rawGhost: Bool) {
        let wasFreeze = cachedFreeze
        let wasTele = cachedTelekill
        let wasGhost = cachedGhost

        let freeze = licensed && rawFreeze
        let tele = licensed && rawTele
        let ghost = licensed && rawGhost

        cachedLicensed = licensed
        cachedFreeze = freeze
        cachedTelekill = tele
        cachedGhost = ghost

        if ghost && !freeze && !tele {
            startGhostPulseIfNeeded()
        } else {
            stopGhostPulse()
        }

        let (cfg, _) = currentConfigSnapshot()
        let ghostHolding = ghost && (!cfg.ghostPulseEnabled || ghostPulseActive)
        let turnedOff = (wasFreeze && !freeze) || (wasTele && !tele) || (wasGhost && !ghost)
        let shouldFlushOutbound = turnedOff && !(freeze || tele || ghostHolding)
        let shouldFlushInbound = (wasFreeze && !freeze) || !(freeze)

        if !licensed {
            clearHeldPackets()
            return
        }
        if shouldFlushOutbound {
            let ghostOnly = wasGhost && !ghost && !wasTele && !tele && !wasFreeze && !freeze
            flushHeldOutboundBurst(ghostOnly: ghostOnly)
        }
        if shouldFlushInbound {
            flushHeldInbound()
        }
    }

    private func startGhostPulseIfNeeded() {
        let (cfg, _) = currentConfigSnapshot()
        stateLock.lock()
        defer { stateLock.unlock() }
        guard ghostPulseTimer == nil else { return }

        ghostPulseActive = true
        guard cfg.ghostPulseEnabled else { return }
        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .userInitiated))
        timer.schedule(deadline: .now() + .milliseconds(cfg.ghostHoldMs))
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
        let (cfg, _) = currentConfigSnapshot()
        if !cfg.ghostPulseEnabled {
            ghostPulseActive = true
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
        scheduleNextGhostStep(ms: nextHold ? cfg.ghostHoldMs : cfg.ghostReleaseMs)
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
        let (cfg, _) = currentConfigSnapshot()
        let ghostHolding = cachedGhost && (!cfg.ghostPulseEnabled || ghostPulseActive)
        return cachedFreeze || cachedTelekill || ghostHolding
    }

    private func isGameUdpPort(_ port: UInt16, cfg: FakeLagEngineConfig, bypass: Set<UInt16>) -> Bool {
        if port < cfg.minGamePort || port > cfg.maxGamePort { return false }
        if bypass.contains(port) { return false }
        return true
    }

    private func shouldHoldOutboundUdp(dstPort: UInt16, payloadLen: Int) -> Bool {
        if !shouldBufferOutbound() { return false }
        let (cfg, bypass) = currentConfigSnapshot()
        guard isGameUdpPort(dstPort, cfg: cfg, bypass: bypass) else { return false }
        if cachedFreeze { return payloadLen >= cfg.freezeMinOutLen }
        if cachedTelekill { return payloadLen >= cfg.teleMinOutLen }
        if cachedGhost { return (cfg.ghostMinOutLen...cfg.ghostMaxOutLen).contains(payloadLen) }
        return false
    }

    private func shouldHoldInboundUdp(srcPort: UInt16, payloadLen: Int) -> Bool {
        if !cachedLicensed || !cachedFreeze { return false }
        let (cfg, bypass) = currentConfigSnapshot()
        guard cfg.freezeHoldInbound else { return false }
        guard isGameUdpPort(srcPort, cfg: cfg, bypass: bypass) else { return false }
        return payloadLen >= cfg.freezeMinInLen
    }

    private func shouldDropInboundCorrection(srcPort: UInt16, payloadLen: Int) -> Bool {
        if !cachedLicensed { return false }
        let (cfg, bypass) = currentConfigSnapshot()
        guard cfg.burstDropTailMs > 0, cfg.burstDropMaxInLen > 0 else { return false }
        guard isGameUdpPort(srcPort, cfg: cfg, bypass: bypass) else { return false }
        let nowMs = Int64(Date().timeIntervalSince1970 * 1000)
        if nowMs < burstDropInboundUntilMs && (cfg.burstDropMinInLen...cfg.burstDropMaxInLen).contains(payloadLen) {
            recordDroppedInbound()
            return true
        }
        return false
    }

    func flushHeldOutboundBurst(ghostOnly: Bool = false) {
        heldLock.lock()
        if heldOutbound.isEmpty || isFlushingOutbound {
            heldLock.unlock()
            return
        }
        isFlushingOutbound = true
        isGhostOnlyFlush = ghostOnly
        heldLock.unlock()

        queue.async { [weak self] in
            guard let self = self else { return }
            defer {
                self.heldLock.lock()
                self.isFlushingOutbound = false
                self.isGhostOnlyFlush = false
                self.heldLock.unlock()
            }

            var overflowCount = 0
            while self.running {
                self.heldLock.lock()
                if self.heldOutbound.isEmpty || self.shouldBufferOutbound() {
                    self.heldLock.unlock()
                    return
                }
                let chunk = self.heldOutbound
                self.heldOutbound.removeAll(keepingCapacity: true)
                let currentGhostOnly = self.isGhostOnlyFlush
                self.heldLock.unlock()

                let (cfg, _) = self.currentConfigSnapshot()
                let batchSize = currentGhostOnly ? max(1, chunk.count) : max(1, cfg.teleBurstBatchSize)
                let delayMs: Int64 = currentGhostOnly
                    ? 1
                    : Int64(chunk.count > cfg.flushLongThreshold ? cfg.flushDelayLongMs : cfg.flushDelayShortMs)
                if !currentGhostOnly && cfg.burstDropTailMs > 0 && cfg.burstDropMaxInLen > 0 {
                    let batchCount = max(1, (chunk.count + batchSize - 1) / batchSize)
                    let nowMs = Int64(Date().timeIntervalSince1970 * 1000)
                    self.burstDropInboundUntilMs = nowMs + Int64(batchCount) * delayMs + Int64(cfg.burstDropTailMs)
                } else {
                    self.burstDropInboundUntilMs = 0
                }

                var sent = 0
                let delayNs = Double(delayMs) / 1000.0
                var nextSendAt = ProcessInfo.processInfo.systemUptime
                for pkt in chunk {
                    if !self.running { return }
                    if pkt.peer.isActive {
                        pkt.peer.send(payload: pkt.payload)
                        sent += 1
                    } else if let relay = pkt.relay,
                              let freshPeer = relay.resolvePeer(key: pkt.key, owner: self) {
                        freshPeer.send(payload: pkt.payload)
                        sent += 1
                    }
                    if delayMs > 0 && (sent % batchSize == 0) {
                        nextSendAt += delayNs
                        let remaining = nextSendAt - ProcessInfo.processInfo.systemUptime
                        if remaining > 0.0005 {
                            usleep(useconds_t(remaining * 1_000_000.0))
                        }
                    }
                }
                self.recordFlushedOutbound(count: sent)
                overflowCount += 1
                if overflowCount >= 3 {
                    // Prevent unbounded trailing overflow loops after long bursts.
                    self.heldLock.lock()
                    let tail = self.heldOutbound
                    self.heldOutbound.removeAll(keepingCapacity: true)
                    self.heldLock.unlock()
                    for pkt in tail where self.running {
                        if pkt.peer.isActive {
                            pkt.peer.send(payload: pkt.payload)
                        } else if let relay = pkt.relay,
                                  let freshPeer = relay.resolvePeer(key: pkt.key, owner: self) {
                            freshPeer.send(payload: pkt.payload)
                        }
                    }
                    self.recordFlushedOutbound(count: tail.count)
                    return
                }
            }
        }
    }

    func flushHeldInbound() {
        let (cfg, _) = currentConfigSnapshot()
        heldLock.lock()
        if heldInbound.isEmpty {
            heldLock.unlock()
            return
        }
        let slice = Array(heldInbound.suffix(cfg.inboundFlushTailCount))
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
                diagLock.lock()
                socksAcceptErrCount += 1
                diagLock.unlock()
                usleep(1000)
                continue
            }
            diagLock.lock()
            socksAcceptCount += 1
            diagLock.unlock()
            var yes: Int32 = 1
            Darwin.setsockopt(clientFd, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size))
            Darwin.setsockopt(clientFd, IPPROTO_TCP, TCP_NODELAY, &yes, socklen_t(MemoryLayout<Int32>.size))
            var tv = timeval(tv_sec: 2, tv_usec: 0)
            Darwin.setsockopt(clientFd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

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

    private func setNonBlocking(_ fd: Int32) {
        let flags = Darwin.fcntl(fd, F_GETFL, 0)
        if flags >= 0 {
            _ = Darwin.fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        }
    }

    private func writeData(fd: Int32, data: Data) -> Bool {
        var offset = 0
        let count = data.count
        var retries = 0
        while offset < count {
            let n = data.withUnsafeBytes { ptr in
                Darwin.send(fd, ptr.baseAddress!.advanced(by: offset), count - offset, 0)
            }
            if n > 0 {
                offset += n
                retries = 0
            } else if n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                retries += 1
                if retries > 2000 || !running { return false }
                usleep(1000)
            } else {
                return false
            }
        }
        return true
    }

    private func makeEndpoint(atyp: UInt8, rawAddr: [UInt8], host: String, port: UInt16) -> (NWEndpoint.Host, NWEndpoint.Port)? {
        guard let nwPort = NWEndpoint.Port(rawValue: port) else { return nil }
        if atyp == 0x01 && rawAddr.count == 4, let ip4 = IPv4Address(Data(rawAddr)) {
            return (.ipv4(ip4), nwPort)
        }
        if atyp == 0x04 && rawAddr.count == 16, let ip6 = IPv6Address(Data(rawAddr)) {
            return (.ipv6(ip6), nwPort)
        }
        if !host.isEmpty {
            return (.name(host, nil), nwPort)
        }
        return nil
    }

    private func handleClient(clientFd: Int32) {
        guard let greeting = readExact(fd: clientFd, count: 2), greeting[0] == 0x05 else {
            diagLock.lock()
            socksHandshakeFailCount += 1
            diagLock.unlock()
            Darwin.close(clientFd)
            return
        }
        let nMethods = Int(greeting[1])
        if nMethods > 0, readExact(fd: clientFd, count: nMethods) == nil {
            diagLock.lock()
            socksHandshakeFailCount += 1
            diagLock.unlock()
            Darwin.close(clientFd)
            return
        }
        guard writeAll(fd: clientFd, bytes: [0x05, 0x00]) else {
            diagLock.lock()
            socksHandshakeFailCount += 1
            diagLock.unlock()
            Darwin.close(clientFd)
            return
        }

        guard let header = readExact(fd: clientFd, count: 4), header[0] == 0x05 else {
            diagLock.lock()
            socksHandshakeFailCount += 1
            diagLock.unlock()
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

    // MARK: - TCP Connect via NWConnection (bypasses utun via prohibitedInterfaceTypes = [.other, .loopback])

    private func makeOutboundParameters(tcpOptions: NWProtocolTCP.Options? = nil) -> NWParameters {
        let params: NWParameters
        if let tcpOptions = tcpOptions {
            params = NWParameters(tls: nil, tcp: tcpOptions)
        } else {
            params = .udp
        }
        params.prohibitedInterfaceTypes = [.other, .loopback]
        params.preferNoProxies = true
        return params
    }

    private func handleTcpConnect(clientFd: Int32, atyp: UInt8, rawAddr: [UInt8], host: String, port: UInt16) {
        guard let (nwHost, nwPort) = makeEndpoint(atyp: atyp, rawAddr: rawAddr, host: host, port: port) else {
            _ = writeAll(fd: clientFd, bytes: [0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            Darwin.close(clientFd)
            return
        }

        let tcpOpts = NWProtocolTCP.Options()
        tcpOpts.noDelay = true
        tcpOpts.connectionTimeout = 5
        let params = makeOutboundParameters(tcpOptions: tcpOpts)
        recordTcpAttempt()

        let conn = NWConnection(host: nwHost, port: nwPort, using: params)
        let session = TcpRelaySession(owner: self, clientFd: clientFd, conn: conn)
        session.start()
    }

    private final class TcpRelaySession {
        weak var owner: LocalSocks5Server?
        let clientFd: Int32
        let conn: NWConnection

        private let lock = NSLock()
        private var closed = false
        private var didReplyReady = false
        private var clientEof = false
        private var remoteDone = false
        private var readSuspended = false
        private var readSource: DispatchSourceRead?
        private var connectTimer: DispatchSourceTimer?
        private var halfCloseTimer: DispatchSourceTimer?

        init(owner: LocalSocks5Server, clientFd: Int32, conn: NWConnection) {
            self.owner = owner
            self.clientFd = clientFd
            self.conn = conn
        }

        func start() {
            guard let owner = owner else {
                Darwin.close(clientFd)
                conn.cancel()
                return
            }

            owner.relaysLock.lock()
            owner.activeTcpSessions[ObjectIdentifier(self)] = self
            owner.relaysLock.unlock()

            let timer = DispatchSource.makeTimerSource(queue: owner.nwQueue)
            timer.schedule(deadline: .now() + 5.0)
            timer.setEventHandler { [weak self] in
                guard let self = self else { return }
                self.lock.lock()
                let shouldFail = !self.closed && !self.didReplyReady
                self.lock.unlock()
                if shouldFail {
                    _ = self.owner?.writeAll(fd: self.clientFd, bytes: [0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    self.close()
                }
            }
            lock.lock()
            connectTimer = timer
            lock.unlock()
            timer.resume()

            conn.stateUpdateHandler = { [weak self] state in
                guard let self = self, let owner = self.owner else { return }
                switch state {
                case .ready:
                    owner.recordTcpReady()
                    self.handleReady(owner: owner)
                case .waiting(let err):
                    owner.recordTcpWait(err)
                case .failed(let err):
                    owner.recordTcpFail(err)
                    self.lock.lock()
                    let needReply = !self.closed && !self.didReplyReady
                    self.lock.unlock()
                    if needReply {
                        _ = owner.writeAll(fd: self.clientFd, bytes: [0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    }
                    self.close()
                case .cancelled:
                    self.close()
                default:
                    break
                }
            }
            conn.start(queue: owner.nwQueue)
        }

        private func handleReady(owner: LocalSocks5Server) {
            lock.lock()
            if closed || didReplyReady {
                lock.unlock()
                return
            }
            didReplyReady = true
            connectTimer?.cancel()
            connectTimer = nil
            lock.unlock()

            guard owner.writeAll(fd: clientFd, bytes: [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]) else {
                close()
                return
            }

            owner.setNonBlocking(clientFd)
            let fd = clientFd
            let src = DispatchSource.makeReadSource(fileDescriptor: fd, queue: owner.ioQueue)
            src.setEventHandler { [weak self] in
                self?.drainClientToRemote()
            }
            src.setCancelHandler {
                Darwin.close(fd)
            }

            lock.lock()
            if closed {
                lock.unlock()
                src.cancel()
                return
            }
            readSource = src
            lock.unlock()
            src.resume()

            pumpRemoteToClient()
        }

        private func drainClientToRemote() {
            guard let owner = owner, owner.running else {
                close()
                return
            }
            var buf = [UInt8](repeating: 0, count: 16384)
            while true {
                lock.lock()
                let isDown = closed || clientEof
                lock.unlock()
                if isDown { return }

                let n = buf.withUnsafeMutableBytes { ptr in
                    Darwin.recv(clientFd, ptr.baseAddress!, ptr.count, MSG_DONTWAIT)
                }
                if n > 0 {
                    conn.send(content: Data(buf[0..<n]), completion: .idempotent)
                } else if n == 0 {
                    onClientEof(owner: owner)
                    return
                } else {
                    if errno == EAGAIN || errno == EWOULDBLOCK {
                        return
                    }
                    if errno == EINTR {
                        continue
                    }
                    close()
                    return
                }
            }
        }

        private func onClientEof(owner: LocalSocks5Server) {
            lock.lock()
            if closed || clientEof {
                lock.unlock()
                return
            }
            clientEof = true
            if let src = readSource, !readSuspended {
                readSuspended = true
                src.suspend()
            }
            let rDone = remoteDone
            if !rDone {
                let timer = DispatchSource.makeTimerSource(queue: owner.ioQueue)
                timer.schedule(deadline: .now() + 10.0)
                timer.setEventHandler { [weak self] in
                    self?.close()
                }
                halfCloseTimer = timer
                timer.resume()
            }
            lock.unlock()

            conn.send(content: nil, isComplete: true, completion: .idempotent)
            if rDone {
                close()
            }
        }

        private func pumpRemoteToClient() {
            conn.receive(minimumIncompleteLength: 1, maximumLength: 16384) { [weak self] data, _, isComplete, error in
                guard let self = self, let owner = self.owner else { return }
                self.lock.lock()
                let isDown = self.closed
                self.lock.unlock()
                if isDown || !owner.running {
                    self.close()
                    return
                }
                if let data = data, !data.isEmpty {
                    if !owner.writeData(fd: self.clientFd, data: data) {
                        self.close()
                        return
                    }
                }
                if isComplete || error != nil {
                    Darwin.shutdown(self.clientFd, SHUT_WR)
                    self.lock.lock()
                    self.remoteDone = true
                    let cDone = self.clientEof
                    self.lock.unlock()
                    if cDone {
                        self.close()
                    }
                    return
                }
                self.pumpRemoteToClient()
            }
        }

        func close() {
            lock.lock()
            if closed {
                lock.unlock()
                return
            }
            closed = true
            connectTimer?.cancel()
            connectTimer = nil
            halfCloseTimer?.cancel()
            halfCloseTimer = nil
            let src = readSource
            let wasSuspended = readSuspended
            readSource = nil
            readSuspended = false
            lock.unlock()

            conn.cancel()
            if let src = src {
                if wasSuspended {
                    src.resume()
                }
                src.cancel()
            } else {
                Darwin.close(clientFd)
            }

            if let owner = owner {
                owner.relaysLock.lock()
                owner.activeTcpSessions.removeValue(forKey: ObjectIdentifier(self))
                owner.relaysLock.unlock()
            }
        }
    }

    // MARK: - UDP Associate via NWConnection (bypasses utun via prohibitedInterfaceTypes = [.other, .loopback])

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

        let reply: [UInt8] = [
            0x05, 0x00, 0x00, 0x01,
            127, 0, 0, 1,
            UInt8((rPort >> 8) & 0xFF),
            UInt8(rPort & 0xFF)
        ]
        guard writeAll(fd: clientFd, bytes: reply) else {
            Darwin.close(relayFd)
            Darwin.close(clientFd)
            return
        }

        let session = UdpRelaySession(owner: self, clientFd: clientFd, relayFd: relayFd)
        relaysLock.lock()
        activeRelays[ObjectIdentifier(session)] = session
        relaysLock.unlock()

        session.start()
    }

    private func wrapSocks5Udp(atyp: UInt8, addrBytes: [UInt8], port: UInt16, payload: Data) -> Data {
        var out = Data([0x00, 0x00, 0x00, atyp])
        out.append(contentsOf: addrBytes)
        out.append(UInt8((port >> 8) & 0xFF))
        out.append(UInt8(port & 0xFF))
        out.append(payload)
        return out
    }

    private final class UdpPeer {
        weak var session: UdpRelaySession?
        let key: UdpPeerKey
        let conn: NWConnection
        var lastUsed: TimeInterval = Date().timeIntervalSince1970
        private var closed = false
        private let lock = NSLock()

        init(session: UdpRelaySession, key: UdpPeerKey, conn: NWConnection) {
            self.session = session
            self.key = key
            self.conn = conn
        }

        var isActive: Bool {
            lock.lock()
            let active = !closed
            lock.unlock()
            return active
        }

        func start(queue: DispatchQueue) {
            conn.stateUpdateHandler = { [weak self] state in
                switch state {
                case .waiting(let err):
                    self?.session?.owner?.recordUdpWait(err)
                case .failed(let err):
                    self?.session?.owner?.recordUdpFail(err)
                    self?.close()
                default:
                    break
                }
            }
            conn.start(queue: queue)
            receiveLoop()
        }

        func send(payload: Data) {
            lock.lock()
            let isDown = closed
            lastUsed = Date().timeIntervalSince1970
            lock.unlock()
            guard !isDown else { return }

            session?.owner?.recordUdpOutbound(port: key.port)
            conn.send(content: payload, completion: .idempotent)
        }

        private func receiveLoop() {
            conn.receiveMessage { [weak self] content, _, _, error in
                guard let self = self, let session = self.session, let owner = session.owner else { return }
                self.lock.lock()
                let isDown = self.closed
                self.lastUsed = Date().timeIntervalSince1970
                self.lock.unlock()

                if isDown || !owner.running || session.isClosed { return }

                if let data = content, !data.isEmpty {
                    let srcPort = self.key.port
                    owner.recordUdpInbound(port: srcPort)
                    let n = data.count
                    if !owner.shouldDropInboundCorrection(srcPort: srcPort, payloadLen: n) {
                        var atyp = self.key.atyp
                        var addrBytes = self.key.addrBytes
                        if atyp == 0x03, case let .hostPort(host, _) = self.conn.currentPath?.remoteEndpoint {
                            switch host {
                            case .ipv4(let v4):
                                atyp = 0x01
                                addrBytes = Array(v4.rawValue)
                            case .ipv6(let v6):
                                atyp = 0x04
                                addrBytes = Array(v6.rawValue)
                            default:
                                break
                            }
                        }
                        if atyp == 0x01 || atyp == 0x04 {
                            let wrapped = owner.wrapSocks5Udp(
                                atyp: atyp,
                                addrBytes: addrBytes,
                                port: srcPort,
                                payload: data
                            )
                            if owner.shouldHoldInboundUdp(srcPort: srcPort, payloadLen: n) {
                                let (cfg, _) = owner.currentConfigSnapshot()
                                owner.heldLock.lock()
                                if owner.heldInbound.count >= cfg.maxHeldPackets {
                                    owner.heldInbound.removeFirst()
                                }
                                owner.heldInbound.append(HeldInbound(relay: session, packetBytes: wrapped))
                                owner.heldLock.unlock()
                            } else {
                                session.sendToRelayClient(wrapped: wrapped)
                            }
                        }
                    }
                }

                if error != nil {
                    self.close()
                    return
                }
                self.receiveLoop()
            }
        }

        func close() {
            lock.lock()
            if closed {
                lock.unlock()
                return
            }
            closed = true
            lock.unlock()
            conn.cancel()
            session?.removePeer(key: key)
        }
    }

    private final class UdpRelaySession {
        weak var owner: LocalSocks5Server?
        let clientFd: Int32
        let relayFd: Int32

        private let lock = NSLock()
        private(set) var isClosed = false
        private var clientAddr: sockaddr_storage?
        private var clientAddrLen: socklen_t = 0
        private var peers: [UdpPeerKey: UdpPeer] = [:]
        private var ctrlSource: DispatchSourceRead?
        private var relaySource: DispatchSourceRead?

        init(owner: LocalSocks5Server, clientFd: Int32, relayFd: Int32) {
            self.owner = owner
            self.clientFd = clientFd
            self.relayFd = relayFd
        }

        func start() {
            guard let owner = owner else {
                Darwin.close(clientFd)
                Darwin.close(relayFd)
                return
            }
            owner.setNonBlocking(clientFd)
            owner.setNonBlocking(relayFd)

            let cfd = clientFd
            let cSrc = DispatchSource.makeReadSource(fileDescriptor: cfd, queue: owner.ioQueue)
            cSrc.setEventHandler { [weak self] in
                self?.drainCtrlSocket()
            }
            cSrc.setCancelHandler {
                Darwin.close(cfd)
            }

            let rfd = relayFd
            let rSrc = DispatchSource.makeReadSource(fileDescriptor: rfd, queue: owner.ioQueue)
            rSrc.setEventHandler { [weak self] in
                self?.drainRelaySocket()
            }
            rSrc.setCancelHandler {
                Darwin.close(rfd)
            }

            lock.lock()
            if isClosed {
                lock.unlock()
                cSrc.cancel()
                rSrc.cancel()
                return
            }
            ctrlSource = cSrc
            relaySource = rSrc
            lock.unlock()

            cSrc.resume()
            rSrc.resume()
        }

        private func drainCtrlSocket() {
            var tmp = [UInt8](repeating: 0, count: 64)
            while !isClosed {
                let n = tmp.withUnsafeMutableBytes { ptr in
                    Darwin.recv(clientFd, ptr.baseAddress!, ptr.count, MSG_DONTWAIT)
                }
                if n > 0 { continue }
                if n == 0 {
                    close()
                    return
                }
                if errno == EAGAIN || errno == EWOULDBLOCK {
                    return
                }
                if errno == EINTR {
                    continue
                }
                close()
                return
            }
        }

        private func drainRelaySocket() {
            var buf = [UInt8](repeating: 0, count: 65535)
            while let owner = owner, owner.running && !isClosed {
                var src = sockaddr_storage()
                var srcLen = socklen_t(MemoryLayout<sockaddr_storage>.size)
                let n = buf.withUnsafeMutableBytes { ptr in
                    withUnsafeMutablePointer(to: &src) { saPtr in
                        saPtr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                            Darwin.recvfrom(relayFd, ptr.baseAddress!, ptr.count, MSG_DONTWAIT, $0, &srcLen)
                        }
                    }
                }
                if n > 0 {
                    lock.lock()
                    if clientAddr == nil {
                        clientAddr = src
                        clientAddrLen = srcLen
                    }
                    lock.unlock()
                    parseAndForwardOutbound(data: buf, length: n)
                } else if n == 0 {
                    return
                } else {
                    if errno == EAGAIN || errno == EWOULDBLOCK {
                        return
                    }
                    if errno == EINTR {
                        continue
                    }
                    close()
                    return
                }
            }
        }

        func removePeer(key: UdpPeerKey) {
            lock.lock()
            peers.removeValue(forKey: key)
            lock.unlock()
        }

        func resolvePeer(key: UdpPeerKey, owner: LocalSocks5Server) -> UdpPeer? {
            return getOrCreatePeer(key: key, owner: owner)
        }

        private func getOrCreatePeer(key: UdpPeerKey, owner: LocalSocks5Server) -> UdpPeer? {
            lock.lock()
            if isClosed {
                lock.unlock()
                return nil
            }
            if let existing = peers[key] {
                existing.lastUsed = Date().timeIntervalSince1970
                lock.unlock()
                return existing
            }
            let (cfg, _) = owner.currentConfigSnapshot()
            var evicted: UdpPeer?
            if peers.count >= cfg.maxUdpPeers,
               let oldest = peers.min(by: { $0.value.lastUsed < $1.value.lastUsed }) {
                evicted = oldest.value
                peers.removeValue(forKey: oldest.key)
            }
            lock.unlock()
            evicted?.close()

            guard let (nwHost, nwPort) = owner.makeEndpoint(
                atyp: key.atyp,
                rawAddr: key.addrBytes,
                host: key.host,
                port: key.port
            ) else {
                return nil
            }

            let params = owner.makeOutboundParameters()
            let conn = NWConnection(host: nwHost, port: nwPort, using: params)
            let peer = UdpPeer(session: self, key: key, conn: conn)
            owner.recordUdpPeerCreated()

            lock.lock()
            if isClosed {
                lock.unlock()
                conn.cancel()
                return nil
            }
            if let raceExisting = peers[key] {
                lock.unlock()
                conn.cancel()
                return raceExisting
            }
            peers[key] = peer
            lock.unlock()

            peer.start(queue: owner.nwQueue)
            return peer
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
            guard dstPort > 0 else { return }
            let payloadLen = length - idx
            let payload = Data(data[idx..<length])

            let key = UdpPeerKey(atyp: atyp, addrBytes: rawAddr, host: domainHost, port: dstPort)
            guard let peer = getOrCreatePeer(key: key, owner: owner) else { return }

            let (cfg, bypass) = owner.currentConfigSnapshot()
            if owner.isGameUdpPort(dstPort, cfg: cfg, bypass: bypass) {
                owner.recordGameUdpSample(port: dstPort, payloadLen: payloadLen)
            }
            if owner.shouldHoldOutboundUdp(dstPort: dstPort, payloadLen: payloadLen) {
                owner.recordCapturedOutbound(
                    freeze: owner.cachedFreeze,
                    tele: owner.cachedTelekill,
                    ghost: owner.cachedGhost
                )
                owner.heldLock.lock()
                if owner.heldOutbound.count >= cfg.maxHeldPackets {
                    owner.heldOutbound.removeFirst()
                }
                owner.heldOutbound.append(
                    HeldOutbound(relay: self, peer: peer, key: key, payload: payload, dstPort: dstPort)
                )
                owner.heldLock.unlock()
                return
            }

            if cfg.teleHoldOverflow && owner.isGameUdpPort(dstPort, cfg: cfg, bypass: bypass) && payloadLen >= cfg.teleMinOutLen {
                owner.heldLock.lock()
                if owner.isFlushingOutbound && !owner.isGhostOnlyFlush {
                    if owner.heldOutbound.count < cfg.maxHeldPackets {
                        owner.heldOutbound.append(
                            HeldOutbound(relay: self, peer: peer, key: key, payload: payload, dstPort: dstPort)
                        )
                    }
                    owner.heldLock.unlock()
                    return
                }
                owner.heldLock.unlock()
            }

            peer.send(payload: payload)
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
            let allPeers = Array(peers.values)
            peers.removeAll()
            let cSrc = ctrlSource
            let rSrc = relaySource
            ctrlSource = nil
            relaySource = nil
            lock.unlock()

            if let cSrc = cSrc {
                cSrc.cancel()
            } else {
                Darwin.close(clientFd)
            }
            if let rSrc = rSrc {
                rSrc.cancel()
            } else {
                Darwin.close(relayFd)
            }

            for peer in allPeers {
                peer.close()
            }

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
