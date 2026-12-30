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

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        let server = LocalSocks5Server()
        let port = server.start()
        guard port > 0 else {
            completionHandler(NSError(domain: AppGroupConfig.tunnelBundleId, code: -1, userInfo: [
                NSLocalizedDescriptionKey: "Không thể mở LocalSocks5Server."
            ]))
            return
        }
        self.socksServer = server
        if let stateData = options?["state"] as? Data {
            applyMessageState(stateData)
        }

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "198.18.0.1")
        settings.mtu = 1500

        let ipv4 = NEIPv4Settings(addresses: ["198.18.0.2"], subnetMasks: ["255.255.255.0"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        ipv4.excludedRoutes = [
            NEIPv4Route(destinationAddress: "127.0.0.0", subnetMask: "255.0.0.0"),
            NEIPv4Route(destinationAddress: "10.0.0.0", subnetMask: "255.0.0.0"),
            NEIPv4Route(destinationAddress: "172.16.0.0", subnetMask: "255.240.0.0"),
            NEIPv4Route(destinationAddress: "192.168.0.0", subnetMask: "255.255.0.0"),
            NEIPv4Route(destinationAddress: "224.0.0.0", subnetMask: "240.0.0.0")
        ]
        settings.ipv4Settings = ipv4

        let useIPv6 = hasGlobalPhysicalIPv6Address()
        ipv6Enabled = useIPv6
        if useIPv6 {
            let ipv6 = NEIPv6Settings(addresses: ["fd88::2"], networkPrefixLengths: [64])
            ipv6.includedRoutes = [NEIPv6Route.default()]
            ipv6.excludedRoutes = [
                NEIPv6Route(destinationAddress: "::1", networkPrefixLength: 128),
                NEIPv6Route(destinationAddress: "fe80::", networkPrefixLength: 10),
                NEIPv6Route(destinationAddress: "ff00::", networkPrefixLength: 8)
            ]
            settings.ipv6Settings = ipv6
        }

        let dns = NEDNSSettings(servers: ["8.8.8.8", "1.1.1.1"])
        dns.matchDomains = [""]
        settings.dnsSettings = dns

        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self = self else { return }
            if let error = error {
                self.netSettingsError = error.localizedDescription
                server.stop()
                self.socksServer = nil
                completionHandler(error)
                return
            }

            self.registerDarwinObserver()
            self.detectedUtunFd = self.findUtunFd(maxFd: 4096) ?? -1

            var tunnelYaml = """
            tunnel:
              mtu: 1500
              ipv4: '198.18.0.2'
            """
            if useIPv6 {
                tunnelYaml += "\n  ipv6: 'fd88::2'"
            }

            let configYaml = """
            \(tunnelYaml)
            socks5:
              port: \(port)
              address: 127.0.0.1
              udp: 'udp'
            misc:
              task-stack-size: 32768
              tcp-buffer-size: 8192
              max-session-count: 192
              connect-timeout: 10000
              read-write-timeout: 60000
              tcp-read-write-timeout: 300000
              udp-read-write-timeout: 60000
              log-file: stderr
              log-level: error
              limit-nofile: 2048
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
                    let code = Socks5Tunnel.run(withConfig: .string(content: configYaml))
                    self.stateLock.lock()
                    self.hevExitCode = code
                    let stillStopping = self.isStopping
                    self.stateLock.unlock()
                    NSLog("[FakeLagTunnel] Socks5Tunnel exited attempt=%d code=%d utunFd=%d", attempt, code, self.detectedUtunFd)
                    if stillStopping || code == 0 {
                        break
                    }
                    usleep(120_000)
                }
            }

            AppGroupConfig.isTunnelRunning = true
            completionHandler(nil)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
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
            completionHandler?(buildDiagnosticsData())
            return
        }
        applyMessageState(messageData)
        completionHandler?(Data([0x4F, 0x4B]))
    }

    private func buildDiagnosticsData() -> Data {
        let stats = Socks5Tunnel.stats
        let utunNow = findUtunFd(maxFd: 4096) ?? -1
        stateLock.lock()
        let started = hevStarted
        let runs = hevRuns
        let exitCode = hevExitCode
        stateLock.unlock()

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
            "downBytes": stats.down.bytes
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

    private func findUtunFd(maxFd: Int32) -> Int32? {
        var ctlInfo = ctl_info()
        withUnsafeMutablePointer(to: &ctlInfo.ctl_name) {
            $0.withMemoryRebound(to: CChar.self, capacity: MemoryLayout.size(ofValue: $0.pointee)) {
                _ = strcpy($0, "com.apple.net.utun_control")
            }
        }
        for fd: Int32 in 0...maxFd {
            var addr = sockaddr_ctl()
            var len = socklen_t(MemoryLayout.size(ofValue: addr))
            let ret = withUnsafeMutablePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    getpeername(fd, $0, &len)
                }
            }
            if ret != 0 || addr.sc_family != AF_SYSTEM {
                continue
            }
            if ctlInfo.ctl_id == 0 {
                let ioRet = ioctl(fd, CTLIOCGINFO, &ctlInfo)
                if ioRet != 0 {
                    continue
                }
            }
            if addr.sc_id == ctlInfo.ctl_id {
                return fd
            }
        }
        return nil
    }

    private func applyMessageState(_ data: Data) {
        guard let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { return }
        let lic = (obj["lic"] as? Bool) ?? AppGroupConfig.isLicensed
        let freeze = (obj["freeze"] as? Bool) ?? false
        let tele = (obj["tele"] as? Bool) ?? false
        let ghost = (obj["ghost"] as? Bool) ?? false
        socksServer?.applyRuntimeFlags(licensed: lic, freeze: freeze, tele: tele, ghost: ghost)
    }

    private func registerDarwinObserver() {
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
