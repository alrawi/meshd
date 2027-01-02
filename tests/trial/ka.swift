// macOS trial: a connection of Network.framework or URLSession to one address,
// used twice a second.   ka tcp|h3|quic NAME HOST PORT
import Foundation
import Network
import Security

setvbuf(stdout, nil, _IOLBF, 0)
func log(_ words: String) { print(String(format: "%.3f", Date().timeIntervalSince1970), words) }
let args = CommandLine.arguments
let mode = args[1], name = args[2], host = args[3], port = args[4]
var count = 0, got = 0
var busy = false

if mode == "h3" {
    final class Metrics: NSObject, URLSessionTaskDelegate {
        var last = ""
        func urlSession(_ s: URLSession, task: URLSessionTask, didFinishCollecting m: URLSessionTaskMetrics) {
            let t = m.transactionMetrics.last
            let now = "protocol \(t?.networkProtocolName ?? "?") reused \(t?.isReusedConnection ?? false) local-port \(t?.localPort ?? 0)"
            let key = String(now)
            if key != last { log("\(name) \(key)"); last = key }
        }
    }
    let session = URLSession(configuration: .ephemeral, delegate: Metrics(), delegateQueue: .main)
    Timer.scheduledTimer(withTimeInterval: 0.5, repeats: true) { _ in
        if busy { return }
        busy = true
        var r = URLRequest(url: URL(string: "https://\(host)/cdn-cgi/trace")!)
        r.assumesHTTP3Capable = true
        r.timeoutInterval = 4
        session.dataTask(with: r) { _, _, error in
            DispatchQueue.main.async {
                busy = false
                got += 1
                if let e = error { log("\(name) error \((e as NSError).code)") }
                else if got % 4 == 0 { log("\(name) alive") }
            }
        }.resume()
    }
} else {
    let parameters: NWParameters = mode == "tls" ? .tls : .tcp
    let c = NWConnection(host: NWEndpoint.Host(host), port: NWEndpoint.Port(port)!, using: parameters)
    c.stateUpdateHandler = { log("\(name) state \($0)") }
    c.viabilityUpdateHandler = { log("\(name) viable \($0)") }
    c.betterPathUpdateHandler = { log("\(name) better-path \($0)") }
    func receive() {
        c.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, complete, error in
            if data != nil { got += 1; if got % 4 == 1 { log("\(name) alive") } }
            if let e = error { log("\(name) DEAD receive-error \(e)"); return }
            if complete { log("\(name) DEAD closed"); return }
            receive()
        }
    }
    c.start(queue: .main)
    receive()
    Timer.scheduledTimer(withTimeInterval: 0.5, repeats: true) { _ in
        count += 1
        let text = "GET /cdn-cgi/trace?\(count) HTTP/1.1\r\nHost: \(host)\r\nConnection: keep-alive\r\n\r\n"
        c.send(content: text.data(using: .utf8), completion: .contentProcessed { e in
            if let e = e, count % 20 == 1 { log("\(name) send-error \(e)") }
        })
    }
}
RunLoop.main.run()
