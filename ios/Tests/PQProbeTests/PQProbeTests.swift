import XCTest
@testable import PQProbe

/// Each line is printed with a "PQLAB|" prefix so run.sh can grep it out of xcodebuild output.
/// Tests never fail on a probe result: the point is to record behavior, not assert it.
final class PQProbeTests: XCTestCase {
    static let scenarios: [(name: String, port: Int, ca: String)] = [
        ("rsa2048", 8443, "rsa2048"),
        ("p256", 8444, "p256"),
        ("p521-tls13", 8445, "p521"),
        ("p521-tls12", 8446, "p521"),
        ("mldsa44", 8447, "mldsa44"),
        ("mldsa65", 8448, "mldsa65"),
        ("mldsa87", 8449, "mldsa87"),
        ("pqkex-only", 8450, "rsa2048"),
    ]

    func testAllScenarios() async throws {
        let os = ProcessInfo.processInfo.operatingSystemVersionString
        print("PQLAB|platform \(os)")
        for s in Self.scenarios {
            let url = try XCTUnwrap(Bundle.module.url(forResource: "\(s.ca)-ca", withExtension: "der",
                                                      subdirectory: "certs"))
            let probe = PQProbe(caDER: try Data(contentsOf: url))
            let r = await probe.run(port: s.port)
            print("PQLAB|\(s.name.padding(toLength: 11, withPad: " ", startingAt: 0)) \(r)")
        }
    }
}
