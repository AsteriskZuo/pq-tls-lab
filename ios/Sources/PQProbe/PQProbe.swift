import Foundation
import Security

/// One URLSession request against a test server, trusting only `caDER` as anchor.
/// Records each stage separately so failures can be attributed:
///   ca_parse   : can SecCertificate parse the CA (algorithm known to Security.framework?)
///   trust_eval : SecTrustEvaluateWithError on the server chain with that anchor
///   request    : did the HTTPS request complete (TLS handshake incl. signature check)
public final class PQProbe: NSObject, URLSessionTaskDelegate {
    public struct Result: CustomStringConvertible {
        public var caParse = "-"
        public var trustEval = "not-called"
        public var request = "-"
        public var tls = "-"
        public var description: String {
            "ca_parse=\(caParse) trust_eval=\(trustEval) request=\(request) tls=\(tls)"
        }
    }

    private let anchor: SecCertificate?
    private var result = Result()

    public init(caDER: Data) {
        anchor = SecCertificateCreateWithData(nil, caDER as CFData)
        super.init()
        result.caParse = anchor == nil ? "FAIL" : "OK"
    }

    public func run(port: Int) async -> Result {
        let url = URL(string: "https://localhost:\(port)/")!
        var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 10)
        req.httpMethod = "GET"
        let config = URLSessionConfiguration.ephemeral
        let session = URLSession(configuration: config)
        do {
            let (_, resp) = try await session.data(for: req, delegate: self)
            result.request = "OK(\((resp as? HTTPURLResponse)?.statusCode ?? -1))"
        } catch let e as NSError {
            result.request = "FAIL(\(e.domain) \(e.code) \(e.localizedDescription))"
        }
        session.invalidateAndCancel()
        return result
    }

    public func urlSession(_ session: URLSession, task: URLSessionTask,
                           didReceive challenge: URLAuthenticationChallenge) async
        -> (URLSession.AuthChallengeDisposition, URLCredential?) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust else {
            return (.performDefaultHandling, nil)
        }
        guard let anchor else {
            result.trustEval = "SKIPPED(no anchor)"
            return (.cancelAuthenticationChallenge, nil)
        }
        SecTrustSetAnchorCertificates(trust, [anchor] as CFArray)
        SecTrustSetAnchorCertificatesOnly(trust, true)
        var err: CFError?
        if SecTrustEvaluateWithError(trust, &err) {
            result.trustEval = "OK"
            return (.useCredential, URLCredential(trust: trust))
        }
        result.trustEval = "FAIL(\((err as Error?)?.localizedDescription ?? "?"))"
        return (.cancelAuthenticationChallenge, nil)
    }

    public func urlSession(_ session: URLSession, task: URLSessionTask,
                           didFinishCollecting metrics: URLSessionTaskMetrics) {
        guard let m = metrics.transactionMetrics.last else { return }
        let v = m.negotiatedTLSProtocolVersion.map { String(format: "0x%04x", $0.rawValue) } ?? "?"
        let c = m.negotiatedTLSCipherSuite.map { String(format: "0x%04x", $0.rawValue) } ?? "?"
        result.tls = "version=\(v) cipher=\(c)"
    }
}
