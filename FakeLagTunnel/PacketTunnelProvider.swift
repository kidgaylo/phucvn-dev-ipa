import Darwin
import Foundation
import Network
import NetworkExtension
import Tun2SocksKit

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private var socksServer: LocalSocks5Server?
    private var darwinRegistered = false
    private let stateLock = NSLock()
    private var isStopping = false
    private var hevStarted = false
    private var hevRuns = 0
    private var hevExitCode: Int32?
    private var detectedUtunFd: Int32 = -1
    private var ipv6Enabled = false
    private var netSettingsError: String = ""
    private var diagTimer: DispatchSourceTimer?
    private var breadcrumbs: [String] = []

    private func recordExtNote(_ note: String) {
        stateLock.lock()
        breadcrumbs.append(note)
        if breadcrumbs.count > 25 {
            breadcrumbs.removeFirst(breadcrumbs.count - 25)
        }
        stateLock.unlock()
        ExtDiagLog.append(note)
    }

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        var otaCfg = AppGroupConfig.engineConfig
        if let stateData = options?["state"] as? Data,
           let obj = (try? JSONSerialization.jsonObject(with: stateData)) as? [String: Any],
           let cfgB64 = obj["cfgB64"] as? String,
           let cfgData = Data(base64Encoded: cfgB64),
           let decodedCfg = try? JSONDecoder().decode(FakeLagEngineConfig.self, from: cfgData) {
            otaCfg = decodedCfg
        }
        let resolvedGrp = ExtDiagLog.resolvedAppGroup()
        let syncModeLabel = resolvedGrp.map { "AppGroup(\($0))" } ?? "AppID-IPC"
        recordExtNote("startTunnel bid=\(Bundle.main.bundleIdentifier ?? "nil") mode=\(syncModeLabel) ota=v\(otaCfg.configVersion)")
        let server = LocalSocks5Server()
        server.applyEngineConfigOverride(otaCfg)
        server.diagProvider = { [weak self] in
            self?.buildDiagnosticsData() ?? Data()
        }
        let port = server.start()
        recordExtNote("socksServer port=\(port)")
        guard port > 0 else {
            recordExtNote("socksServer failed port=0")
            completionHandler(NSError(domain: AppGroupConfig.tunnelBundleId, code: -1, userInfo: [
                NSLocalizedDescriptionKey: "Không thể mở LocalSocks5Server."
            ]))
            return
        }
        self.socksServer = server
        if let stateData = options?["state"] as? Data {
            applyMessageState(stateData)
        } else if resolvedGrp == nil,
                  let savedCfgData = UserDefaults.standard.data(forKey: "fakelag_ext_ipc_cfg"),
                  let savedCfg = try? JSONDecoder().decode(FakeLagEngineConfig.self, from: savedCfgData) {
            let savedLic = UserDefaults.standard.bool(forKey: "fakelag_ext_ipc_lic")
            server.applyEngineConfigOverride(savedCfg)
            server.applyRuntimeFlags(licensed: savedLic, freeze: false, tele: false, ghost: false)
        }

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "254.1.1.1")
        settings.mtu = NSNumber(value: otaCfg.tunnelMtu)

        let ipv4 = NEIPv4Settings(addresses: ["198.18.0.2"], subnetMasks: ["255.255.255.255"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        ipv4.excludedRoutes = [
            NEIPv4Route(destinationAddress: "10.0.0.0", subnetMask: "255.0.0.0"),
            NEIPv4Route(destinationAddress: "172.16.0.0", subnetMask: "255.240.0.0"),
            NEIPv4Route(destinationAddress: "192.168.0.0", subnetMask: "255.255.0.0"),
            NEIPv4Route(destinationAddress: "224.0.0.0", subnetMask: "240.0.0.0")
        ]
        settings.ipv4Settings = ipv4

        let useIPv6 = !otaCfg.forceDisableIPv6 && !hasPhysicalIPv4Address() && hasGlobalPhysicalIPv6Address()
        ipv6Enabled = useIPv6
        if useIPv6 {
            let ipv6 = NEIPv6Settings(addresses: ["fd88::2"], networkPrefixLengths: [64])
            ipv6.includedRoutes = [NEIPv6Route.default()]
            ipv6.excludedRoutes = [
                NEIPv6Route(destinationAddress: "fe80::", networkPrefixLength: 10),
                NEIPv6Route(destinationAddress: "ff00::", networkPrefixLength: 8)
            ]
            settings.ipv6Settings = ipv6
        }

        let dns = NEDNSSettings(servers: otaCfg.dnsServers.isEmpty ? ["8.8.8.8", "1.1.1.1"] : otaCfg.dnsServers)
        dns.matchDomains = [""]
        settings.dnsSettings = dns

        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self = self else { return }
            if let error = error {
                self.netSettingsError = error.localizedDescription
                self.recordExtNote("setTunnelNetworkSettings error=\(error.localizedDescription)")
                server.stop()
                self.socksServer = nil
                completionHandler(error)
                return
            }

            let phys4 = self.hasPhysicalIPv4Address()
            let phys6 = self.hasGlobalPhysicalIPv6Address()
            let lbRes = self.probeLoopbackSocks5(port: port)
            self.registerDarwinObserver()
            self.detectedUtunFd = self.findUtunFd(maxFd: 4096) ?? -1
            self.recordExtNote("netSettings ok ipv6=\(useIPv6) phys4=\(phys4) phys6=\(phys6) lb=\(lbRes) utunFd=\(self.detectedUtunFd)")

            let hevLogPath = (NSTemporaryDirectory() as NSString).appendingPathComponent("hev_socks5.log")
            try? FileManager.default.removeItem(atPath: hevLogPath)

            let configYaml = """
            tunnel:
              mtu: \(otaCfg.tunnelMtu)
            socks5:
              port: \(port)
              address: 127.0.0.1
              udp: 'udp'
            misc:
              task-stack-size: 24576
              tcp-buffer-size: 4096
              max-session-count: \(otaCfg.maxSessionCount)
              connect-timeout: \(otaCfg.connectTimeoutMs)
              read-write-timeout: \(otaCfg.rwTimeoutMs)
              log-file: \(hevLogPath)
              log-level: debug
            """

            self.stateLock.lock()
            self.isStopping = false
            self.hevStarted = true
            self.stateLock.unlock()

            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                guard let self = self else { return }
                for attempt in 1...6 {
                    self.stateLock.lock()
                    let stopping = self.isStopping
                    self.hevRuns = attempt
                    self.stateLock.unlock()
                    if stopping { break }

                    self.detectedUtunFd = self.findUtunFd(maxFd: 4096) ?? -1
                    self.recordExtNote("hev starting attempt=\(attempt) utunFd=\(self.detectedUtunFd)")
                    let code = Socks5Tunnel.run(withConfig: .string(content: configYaml))
                    self.stateLock.lock()
                    self.hevExitCode = code
                    let stillStopping = self.isStopping
                    self.stateLock.unlock()
                    self.recordExtNote("hev exited attempt=\(attempt) code=\(code) utunFd=\(self.detectedUtunFd)")
                    NSLog("[FakeLagTunnel] Socks5Tunnel exited attempt=%d code=%d utunFd=%d", attempt, code, self.detectedUtunFd)
                    if stillStopping || code == 0 {
                        break
                    }
                    usleep(120_000)
                }
            }

            self.startDiagTimer()
            AppGroupConfig.isTunnelRunning = true
            completionHandler(nil)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        ExtDiagLog.append("stopTunnel reason=\(reason.rawValue)")
        diagTimer?.cancel()
        diagTimer = nil
        stateLock.lock()
        isStopping = true
        stateLock.unlock()
        unregisterDarwinObserver()
        socksServer?.flushHeldOutboundBurst()
        socksServer?.flushHeldInbound()
        Socks5Tunnel.quit()
        socksServer?.stop()
        socksServer = nil
        AppGroupConfig.isTunnelRunning = false
        completionHandler()
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        if let obj = (try? JSONSerialization.jsonObject(with: messageData)) as? [String: Any],
           (obj["op"] as? String) == "diag" {
            let data = buildDiagnosticsData()
            ExtDiagLog.append("handleAppMessage diag bytes=\(data.count)")
            completionHandler?(data)
            return
        }
        applyMessageState(messageData)
        completionHandler?(Data([0x4F, 0x4B]))
    }

    private func startDiagTimer() {
        diagTimer?.cancel()
        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
        timer.schedule(deadline: .now() + 2.0, repeating: 3.0)
        timer.setEventHandler { [weak self] in
            self?.writePeriodicDiagSnapshot()
        }
        diagTimer = timer
        timer.resume()
    }

    private func writePeriodicDiagSnapshot() {
        let stats = Socks5Tunnel.stats
        let sd = socksServer?.diagDictionary() ?? [:]
        let tcpT = (sd["tcpTotal"] as? Int64) ?? 0
        let tcpOk = (sd["tcpReady"] as? Int64) ?? 0
        let tcpW = (sd["tcpWait"] as? Int64) ?? 0
        let tcpF = (sd["tcpFail"] as? Int64) ?? 0
        let dnsO = (sd["udpDnsOut"] as? Int64) ?? 0
        let dnsI = (sd["udpDnsIn"] as? Int64) ?? 0
        let uO = (sd["udpOtherOut"] as? Int64) ?? 0
        let uI = (sd["udpOtherIn"] as? Int64) ?? 0
        let uW = (sd["udpWait"] as? Int64) ?? 0
        let uF = (sd["udpFail"] as? Int64) ?? 0
        let tErr = (sd["lastTcpErr"] as? String) ?? ""
        let uErr = (sd["lastUdpErr"] as? String) ?? ""
        let mF = (sd["modeFreeze"] as? Bool) == true ? 1 : 0
        let mT = (sd["modeTele"] as? Bool) == true ? 1 : 0
        let mG = (sd["modeGhost"] as? Bool) == true ? 1 : 0
        let hO = (sd["heldOut"] as? Int) ?? 0
        let hI = (sd["heldIn"] as? Int) ?? 0
        let cF = (sd["capFreeze"] as? Int64) ?? 0
        let cT = (sd["capTele"] as? Int64) ?? 0
        let cG = (sd["capGhost"] as? Int64) ?? 0
        let fl = (sd["flushedOut"] as? Int64) ?? 0
        let gp = (sd["lastGamePort"] as? Int) ?? 0
        let gl = (sd["lastGameLen"] as? Int) ?? 0
        var line = "tick tun=\(stats.up.packets)/\(stats.down.packets) tcp=\(tcpT)(ok=\(tcpOk),w=\(tcpW),f=\(tcpF)) dns=\(dnsO)/\(dnsI) udp=\(uO)/\(uI)(w=\(uW),f=\(uF)) m=F\(mF)/T\(mT)/G\(mG) q=\(hO)/\(hI) cap=\(cF)/\(cT)/\(cG) fl=\(fl) g=\(gp):\(gl)"
        if !tErr.isEmpty { line += " tcpErr=\(tErr)" }
        if !uErr.isEmpty { line += " udpErr=\(uErr)" }
        ExtDiagLog.append(line)

        let hevLogPath = (NSTemporaryDirectory() as NSString).appendingPathComponent("hev_socks5.log")
        if let attrs = try? FileManager.default.attributesOfItem(atPath: hevLogPath),
           let sz = attrs[.size] as? NSNumber,
           sz.intValue > 65_536 {
            try? "".write(toFile: hevLogPath, atomically: true, encoding: .utf8)
        }
    }

    private func buildDiagnosticsData() -> Data {
        let stats = Socks5Tunnel.stats
        let utunNow = findUtunFd(maxFd: 4096) ?? -1
        stateLock.lock()
        let started = hevStarted
        let runs = hevRuns
        let exitCode = hevExitCode
        var notes = breadcrumbs
        stateLock.unlock()

        let hevLogPath = (NSTemporaryDirectory() as NSString).appendingPathComponent("hev_socks5.log")
        if let hevLogText = try? String(contentsOfFile: hevLogPath, encoding: .utf8) {
            let tailLines = hevLogText
                .split(separator: "\n", omittingEmptySubsequences: true)
                .suffix(8)
                .map { "hev: \($0)" }
            notes.append(contentsOf: tailLines)
        } else {
            notes.append("hev: no-log-file")
        }

        var payload: [String: Any] = [
            "extBundleId": Bundle.main.bundleIdentifier ?? "unknown",
            "utunFdInit": Int(detectedUtunFd),
            "utunFdNow": Int(utunNow),
            "ipv6": ipv6Enabled,
            "hevStarted": started,
            "hevRuns": runs,
            "netErr": netSettingsError,
            "upPkts": stats.up.packets,
            "upBytes": stats.up.bytes,
            "downPkts": stats.down.packets,
            "downBytes": stats.down.bytes,
            "breadcrumbs": notes
        ]
        if let exitCode = exitCode {
            payload["hevExitCode"] = Int(exitCode)
        }
        if let serverDiag = socksServer?.diagDictionary() {
            for (k, v) in serverDiag {
                payload[k] = v
            }
        }
        return (try? JSONSerialization.data(withJSONObject: payload, options: [])) ?? Data()
    }

    private func probeLoopbackSocks5(port: UInt16) -> String {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return "sockErr(\(errno))" }
        defer { Darwin.close(fd) }

        var tv = timeval(tv_sec: 1, tv_usec: 0)
        Darwin.setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        Darwin.setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

        let cRes = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard cRes == 0 else { return "connErr(\(errno))" }

        let greet: [UInt8] = [0x05, 0x01, 0x00]
        let sent = greet.withUnsafeBytes { Darwin.send(fd, $0.baseAddress, greet.count, 0) }
        guard sent == greet.count else { return "sendErr(\(errno))" }

        var reply = [UInt8](repeating: 0, count: 2)
        let recvd = reply.withUnsafeMutableBytes { Darwin.recv(fd, $0.baseAddress, 2, 0) }
        guard recvd == 2, reply[0] == 0x05, reply[1] == 0x00 else {
            return "badReply(n=\(recvd),e=\(errno))"
        }
        return "OK"
    }

    private func findUtunFd(maxFd: Int32) -> Int32? {
        for fd: Int32 in 0...maxFd {
            var ss = sockaddr_storage()
            var len = socklen_t(MemoryLayout<sockaddr_storage>.size)
            let ret = withUnsafeMutablePointer(to: &ss) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.getpeername(fd, $0, &len)
                }
            }
            if ret == 0 && ss.ss_family == sa_family_t(AF_SYSTEM) {
                return fd
            }
        }
        return nil
    }

    private func applyMessageState(_ data: Data) {
        guard let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { return }
        if let cfgB64 = obj["cfgB64"] as? String,
           let cfgData = Data(base64Encoded: cfgB64),
           let decodedCfg = try? JSONDecoder().decode(FakeLagEngineConfig.self, from: cfgData) {
            socksServer?.applyEngineConfigOverride(decodedCfg)
            if ExtDiagLog.resolvedAppGroup() == nil {
                UserDefaults.standard.set(cfgData, forKey: "fakelag_ext_ipc_cfg")
            }
        } else if ExtDiagLog.resolvedAppGroup() != nil {
            socksServer?.reloadEngineConfigOnly()
        }
        let lic = (obj["lic"] as? Bool) ?? AppGroupConfig.isLicensed
        if ExtDiagLog.resolvedAppGroup() == nil {
            UserDefaults.standard.set(lic, forKey: "fakelag_ext_ipc_lic")
        }
        let freeze = (obj["freeze"] as? Bool) ?? false
        let tele = (obj["tele"] as? Bool) ?? false
        let ghost = (obj["ghost"] as? Bool) ?? false
        socksServer?.applyRuntimeFlags(licensed: lic, freeze: freeze, tele: tele, ghost: ghost)
    }

    private func registerDarwinObserver() {
        // Without a shared App Group container, UserDefaults.standard belongs to the extension
        // sandbox only and would reset license/config back to defaults; AppID-IPC handles sync.
        guard ExtDiagLog.resolvedAppGroup() != nil else { return }
        guard !darwinRegistered else { return }
        darwinRegistered = true
        let ptr = Unmanaged.passUnretained(self).toOpaque()
        DarwinNotifier.observe(name: AppGroupConfig.stateChangedNotification, observer: ptr) { _, observer, _, _, _ in
            guard let observer = observer else { return }
            let provider = Unmanaged<PacketTunnelProvider>.fromOpaque(observer).takeUnretainedValue()
            provider.socksServer?.reloadRuntimeFlags()
        }
    }

    private func unregisterDarwinObserver() {
        guard darwinRegistered else { return }
        darwinRegistered = false
        let ptr = Unmanaged.passUnretained(self).toOpaque()
        DarwinNotifier.removeObserver(ptr)
    }

    private func hasPhysicalIPv4Address() -> Bool {
        var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
        guard Darwin.getifaddrs(&ifaddrPtr) == 0, let first = ifaddrPtr else { return false }
        defer { Darwin.freeifaddrs(first) }

        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let cur = ptr {
            let flags = Int32(cur.pointee.ifa_flags)
            let isUp = (flags & (IFF_UP | IFF_RUNNING)) == (IFF_UP | IFF_RUNNING)
            let isLoopback = (flags & IFF_LOOPBACK) != 0
            let name = String(cString: cur.pointee.ifa_name)
            let isPhysical = (name.hasPrefix("en") || name.hasPrefix("pdp_ip")) && !name.hasPrefix("utun")

            if isUp && !isLoopback && isPhysical,
               let sa = cur.pointee.ifa_addr,
               sa.pointee.sa_family == UInt8(AF_INET) {
                return true
            }
            ptr = cur.pointee.ifa_next
        }
        return false
    }

    private func hasGlobalPhysicalIPv6Address() -> Bool {
        var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
        guard Darwin.getifaddrs(&ifaddrPtr) == 0, let first = ifaddrPtr else { return false }
        defer { Darwin.freeifaddrs(first) }

        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let cur = ptr {
            let flags = Int32(cur.pointee.ifa_flags)
            let isUp = (flags & (IFF_UP | IFF_RUNNING)) == (IFF_UP | IFF_RUNNING)
            let isLoopback = (flags & IFF_LOOPBACK) != 0
            let name = String(cString: cur.pointee.ifa_name)
            let isPhysical = (name.hasPrefix("en") || name.hasPrefix("pdp_ip")) && !name.hasPrefix("utun")

            if isUp && !isLoopback && isPhysical,
               let sa = cur.pointee.ifa_addr,
               sa.pointee.sa_family == UInt8(AF_INET6) {
                let sin6 = sa.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee }
                var addrCopy = sin6.sin6_addr
                let bytes = withUnsafeBytes(of: &addrCopy) { Array($0) }
                // Only enable IPv6 tunnel route when physical interface has global unicast 2000::/3
                if (bytes[0] & 0xE0) == 0x20 {
                    return true
                }
            }
            ptr = cur.pointee.ifa_next
        }
        return false
    }
}
