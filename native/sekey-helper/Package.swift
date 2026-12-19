// swift-tools-version:5.9
import PackageDescription

// The CryptoKit file-store design (SecureEnclave.P256 + dataRepresentation)
// needs no Keychain, no keychain-access-groups entitlement, no bundle ID, and
// no provisioning profile — so this is a plain executable target with no
// Info.plist embedding or unsafe linker flags. Ad-hoc signing (build.sh) is
// sufficient for Secure Enclave use.
let package = Package(
    name: "hermes-mordred-sekey",
    platforms: [
        .macOS(.v13),
    ],
    targets: [
        .executableTarget(
            name: "hermes-mordred-sekey",
            path: "Sources/hermes-mordred-sekey"
        ),
        .testTarget(name: "PresenceTests", dependencies: ["hermes-mordred-sekey"]),
    ]
)
