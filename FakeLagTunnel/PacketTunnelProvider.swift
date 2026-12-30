import Foundation
import Network
import NetworkExtension
import Tun2SocksKit

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private var socksServer: LocalSocks5Server?
    private var darwinRegistered = false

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

        if hasGlobalPhysicalIPv6Address() {
            let ipv6 = NEIPv6Settings(addresses: ["fd88::2"], networkPrefixLengths: [64])
            ipv6.includedRoutes = [NEIPv6Route.default()]
            settings.ipv6Settings = ipv6
        }

        let dns = NEDNSSettings(servers: ["8.8.8.8", "1.1.1.1"])
        dns.matchDomains = [""]
        settings.dnsSettings = dns

        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self = self else { return }
            if let error = error {
                server.stop()
                self.socksServer = nil
                completionHandler(error)
                return
            }

            self.registerDarwinObserver()

            let configYaml = """
            tunnel:
              mtu: 1500
            socks5:
              port: \(port)
              address: 127.0.0.1
              udp: 'udp'
            misc:
              task-stack-size: 24576
              tcp-buffer-size: 8192
              max-session-count: 256
              connect-timeout: 10000
              read-write-timeout: 60000
              log-file: stderr
              log-level: error
              limit-nofile: 2048
            """

            DispatchQueue.global(qos: .userInitiated).async {
                Socks5Tunnel.run(withConfig: .string(content: configYaml)) { code in
                    NSLog("[FakeLagTunnel] Socks5Tunnel exited code=%d", code)
                }
            }

            AppGroupConfig.isTunnelRunning = true
            completionHandler(nil)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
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
        applyMessageState(messageData)
        completionHandler?(Data([0x4F, 0x4B]))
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
