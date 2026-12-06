// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "HostCheck",
    platforms: [.iOS(.v15), .macOS(.v12)],
    targets: [
        .target(name: "SDKVerify", linkerSettings: [.linkedFramework("Security")]),
        .testTarget(name: "HostCheckTests", dependencies: ["SDKVerify"], resources: [.copy("chains")]),
    ],
    cxxLanguageStandard: .cxx17
)
