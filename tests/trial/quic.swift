// macOS trial: Network.framework's own QUIC.
//   quic NAME HOST IDLE_MILLISECONDS (0: the system's default)
import Foundation
import Network
import Security

setvbuf(stdout, nil, _IOLBF, 0)
func log(_ words: String) { print(String(format: "%.3f", Date().timeIntervalSince1970), words) }
let args = CommandLine.arguments
let name = args[1]
let options = NWProtocolQUIC.Options(alpn: ["trial"])
if let idle = Int(args[3]), idle > 0 { options.idleTimeout = idle }
sec_protocol_options_set_verify_block(options.securityProtocolOptions, { _, _, done in done(true) }, .main)
let c = NWConnection(host: NWEndpoint.Host(args[2]), port: 443, using: NWParameters(quic: options))
var said = Set<String>()
var count = 0
var got = false
func once(_ s: String) { if said.insert(s).inserted { log("\(name) \(s)") } }
c.stateUpdateHandler = { log("\(name) state \($0)") }
func receive() {
    c.receive(minimumIncompleteLength: 1, maximumLength: 2000) { data, _, complete, error in
        if data != nil && !got { got = true; log("\(name) answered") }
        if let e = error { once("DEAD receive-error \(e)"); return }
        if complete { once("DEAD closed"); return }
        receive()
    }
}
c.start(queue: .main)
receive()
Timer.scheduledTimer(withTimeInterval: 0.5, repeats: true) { _ in
    count += 1
    c.send(content: "\(name) \(count)\n".data(using: .utf8), completion: .contentProcessed { e in
        if let e = e { once("send-error \(e)") }
    })
}
RunLoop.main.run()
