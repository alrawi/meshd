import Foundation
import Network
setvbuf(stdout, nil, _IOLBF, 0)
func log(_ s: String) { print(String(format: "%.3f", Date().timeIntervalSince1970), s) }
let c = NWConnection(host: "www.cloudflare.com", port: 80, using: .tcp)
c.stateUpdateHandler = { log("state \($0) path \(c.currentPath.map { "\($0.localEndpoint.map { "\($0)" } ?? "-")" } ?? "-")") }
var answers = 0
func receive() {
  c.receive(minimumIncompleteLength: 1, maximumLength: 65536) { _, _, complete, error in
    if let e = error { log("error \(e) after \(answers) answers"); return }
    if complete { log("closed"); return }
    answers += 1; receive()
  }
}
c.start(queue: .main); receive()
Timer.scheduledTimer(withTimeInterval: 0.5, repeats: true) { _ in
  c.send(content: "GET /cdn-cgi/trace HTTP/1.1\r\nHost: www.cloudflare.com\r\n\r\n".data(using: .utf8), completion: .contentProcessed { _ in })
}
Timer.scheduledTimer(withTimeInterval: 5, repeats: true) { _ in log("answers \(answers)") }
RunLoop.main.run()
