// macos-oldconn.sh: a connection of Network.framework, used twice a second.
//   nw NAME ADDRESS PORT
import Foundation
import Network

setvbuf(stdout, nil, _IOLBF, 0)
func log(_ words: String) { print(String(format: "%.3f", Date().timeIntervalSince1970), words) }
let args = CommandLine.arguments
let name = args[1]
let c = NWConnection(host: NWEndpoint.Host(args[2]), port: NWEndpoint.Port(args[3])!, using: .tcp)
c.stateUpdateHandler = { log("\(name) state \($0)") }
func receive() {
    c.receive(minimumIncompleteLength: 1, maximumLength: 65536) { _, _, complete, error in
        if let e = error { log("\(name) error \(e)"); return }
        if complete { log("\(name) closed"); return }
        receive()
    }
}
c.start(queue: .main)
receive()
var count = 0
Timer.scheduledTimer(withTimeInterval: 0.5, repeats: true) { _ in
    count += 1
    // (the played gateway writes down the first line)
    c.send(content: "GET /\(name)?\(count) HTTP/1.1\r\n\r\n".data(using: .utf8), completion: .contentProcessed { _ in })
}
RunLoop.main.run()
