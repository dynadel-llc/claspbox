// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "SecureVaultCrypto",
    platforms: [
        .iOS(.v26),
        .macOS(.v26),
        .visionOS(.v26),
    ],
    products: [
        .library(
            name: "SecureVaultCrypto",
            targets: ["SecureVaultCrypto"]
        ),
        .executable(
            name: "svback-verify",
            targets: ["svback-verify"]
        ),
    ],
    targets: [
        .target(
            name: "SecureVaultCrypto"
        ),
        .executableTarget(
            name: "svback-verify",
            dependencies: ["SecureVaultCrypto"]
        ),
        .testTarget(
            name: "SecureVaultCryptoTests",
            dependencies: ["SecureVaultCrypto"]
        ),
    ]
)
