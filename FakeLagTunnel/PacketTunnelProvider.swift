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
            completionHandler(NSError(domain: "com.phucvn.fakelag.tunnel", code: -1, userInfo: [
                NSLocalizedDescriptionKey: "Không thể mở LocalSocks5Server."
            ]))
            return
        }
        self.socksServer = server

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        settings.mtu = 1500

        let ipv4 = NEIPv4Settings(addresses: ["10.88.0.2"], subnetMasks: ["255.255.255.255"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        settings.ipv4Settings = ipv4

        if hasGlobalIPv6Address() {
            let ipv6 = NEIPv6Settings(addresses: ["fd88::2"], networkPrefixLengths: [128])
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
              task-stack-size: 20480
              tcp-buffer-size: 4096
              max-session-count: 512
              connect-timeout: 5000
              read-write-timeout: 60000
              log-file: stderr
              log-level: error
              limit-nofile: 4096
            """

            DispatchQueue.global(qos: .userInitiated).async {
                Socks5Tunnel.run(withConfig: .string(content: configYaml)) { _ in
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

    private func hasGlobalIPv6Address() -> Bool {
        var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
        guard Darwin.getifaddrs(&ifaddrPtr) == 0, let first = ifaddrPtr else { return false }
        defer { Darwin.freeifaddrs(first) }

        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let cur = ptr {
            if let sa = cur.pointee.ifa_addr, sa.pointee.sa_family == UInt8(AF_INET6) {
                let sin6 = sa.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee }
                var addrCopy = sin6.sin6_addr
                let bytes = withUnsafeBytes(of: &addrCopy) { Array($0) }
                let isLinkLocal = bytes[0] == 0xFE && (bytes[1] & 0xC0) == 0x80
                let isLoopback = bytes.dropLast().allSatisfy { $0 == 0 } && bytes.last == 1
                if !isLinkLocal && !isLoopback {
                    return true
                }
            }
            ptr = cur.pointee.ifa_next
        }
        return false
    }
}
