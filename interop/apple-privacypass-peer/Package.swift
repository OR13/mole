// swift-tools-version: 6.1
import PackageDescription

let package = Package(
    name: "MolePrivacyPassPeer",
    platforms: [.macOS(.v15)],
    dependencies: [
        .package(url: "https://github.com/apple/swift-crypto.git", revision: "95ba0316a9b733e92bb6b071255ff46263bbe7dc"),
        .package(url: "https://github.com/apple/swift-asn1.git", revision: "917b472dbe53ba699cbb0495f9a95a084bc6364d"),
    ],
    targets: [
        .target(name: "Util"),
        .target(name: "PrivacyPass", dependencies: [
            "Util",
            .product(name: "Crypto", package: "swift-crypto"),
            .product(name: "_CryptoExtras", package: "swift-crypto"),
            .product(name: "SwiftASN1", package: "swift-asn1"),
        ]),
        .executableTarget(name: "MolePrivacyPassPeer", dependencies: [
            "PrivacyPass", .product(name: "Crypto", package: "swift-crypto"),
        ]),
    ]
)
