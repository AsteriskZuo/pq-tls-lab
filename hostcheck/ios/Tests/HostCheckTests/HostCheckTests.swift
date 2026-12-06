import XCTest
import SDKVerify

/// Lines prefixed with "HOSTCHECK|" are grepped out by run.sh. Tests record results, they don't assert.
final class HostCheckTests: XCTestCase {
    // Chains captured by core/msync_tls (what the SDK core hands to the platform callback).
    static let chains = ["github", "baidu", "selfsigned"]
    // Domain strings to pass. "tcp:39.107.10.65" is the format ChatClient::getDomain() produces.
    static let domains = ["tcp:39.107.10.65", "msync-im1.easemob.com", "github.com"]

    func load(_ name: String) throws -> [Data] {
        let dir = try XCTUnwrap(Bundle.module.url(forResource: name, withExtension: nil, subdirectory: "chains"))
        let files = try FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)
            .filter { $0.pathExtension == "der" }
            .sorted { $0.lastPathComponent < $1.lastPathComponent }
        return try files.map { try Data(contentsOf: $0) }
    }

    func testHostCheck() throws {
        print("HOSTCHECK|platform \(ProcessInfo.processInfo.operatingSystemVersionString)")
        for c in Self.chains {
            let chain = try load(c)
            for d in Self.domains {
                print("HOSTCHECK|sdk  chain=\(c) domain=\(d) -> \(SDKVerify.sdkVerifyChain(chain, domain: d))")
            }
            for h in ["msync-im1.easemob.com", "github.com", "baidu.com"] {
                print("HOSTCHECK|ssl  chain=\(c) host=\(h) -> \(SDKVerify.sslPolicyVerifyChain(chain, host: h))")
            }
        }
    }
}
