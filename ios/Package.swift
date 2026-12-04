// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "PQProbe",
    platforms: [.iOS(.v15), .macOS(.v12)],
    targets: [
        .target(name: "PQProbe"),
        .testTarget(
            name: "PQProbeTests",
            dependencies: ["PQProbe"],
            resources: [.copy("certs")]
        ),
    ]
)
