// macOS trial: the system's own network stack, as real programs use it.
//   real url NAME URL            one URLSession (it keeps its connection)
//   real tcp NAME HOST PORT      an NWConnection over TCP
//   real udp NAME HOST PORT      an NWConnection over UDP
import Foundation
import Network

setvbuf(stdout, nil, _IOLBF, 0)
func log(_ words: String) { print(String(format: "%.3f", Date().timeIntervalSince1970), words) }
let args = CommandLine.arguments
let mode = args[1], name = args[2]
var count = 0

if mode == "url" {
    let config = URLSessionConfiguration.ephemeral
    config.timeoutIntervalForRequest = 4
    let session = URLSession(configuration: config)
    var last = ""
    var busy = false
    Timer.scheduledTimer(withTimeInterval: 0.5, repeats: true) { _ in
        if busy { return }
        busy = true
        count += 1
        session.dataTask(with: URL(string: args[3])!) { _, response, error in
            let now = error.map { "error \(($0 as NSError).code)" } ?? "status \((response as! HTTPURLResponse).statusCode)"
            DispatchQueue.main.async {
                if now != last { log("\(name) \(now) at request \(count)") }
                last = now
                busy = false
            }
        }.resume()
    }
} else {
    let c = NWConnection(host: NWEndpoint.Host(args[3]), port: NWEndpoint.Port(args[4])!, using: mode == "udp" ? .udp : .tcp)
    var said = Set<String>()
    func once(_ s: String) { if said.insert(s).inserted { log("\(name) \(s)") } }
    c.stateUpdateHandler = { log("\(name) state \($0)") }
    c.viabilityUpdateHandler = { log("\(name) viable \($0)") }
    c.betterPathUpdateHandler = { log("\(name) better-path \($0)") }
    func receive() {
        c.receiveMessage { data, _, complete, error in
            if let e = error { once("receive-error \(e)"); if mode == "tcp" { return } }
            if mode == "tcp" && data == nil && complete { once("closed"); return }
            receive()
        }
    }
    func receiveStream() {
        c.receive(minimumIncompleteLength: 1, maximumLength: 2000) { _, _, complete, error in
            if let e = error { once("receive-error \(e)"); return }
            if complete { once("closed"); return }
            receiveStream()
        }
    }
    c.start(queue: .main)
    if mode == "udp" { receive() } else { receiveStream() }
    Timer.scheduledTimer(withTimeInterval: 0.5, repeats: true) { _ in
        count += 1
        c.send(content: "\(name) \(count)\n".data(using: .utf8), completion: .contentProcessed { e in
            if let e = e { once("send-error \(e)") }
        })
    }
}
RunLoop.main.run()
