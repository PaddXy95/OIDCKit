// swift-tools-version:6.3
import PackageDescription

let package = Package(
    name: "OIDCKit",
    platforms: [
        .macOS(.v14),
    ],
    products: [
        // OpenID Connect sign-in for Vapor apps: discovery, JWKS, token exchange, ID token validation, flow cookie.
        .library(name: "OIDCKit", targets: ["OIDCKit"]),
        // Fakes and test keys for apps that test their sign-in without a real provider.
        .library(name: "OIDCKitTesting", targets: ["OIDCKitTesting"]),
    ],
    dependencies: [
        .package(url: "https://github.com/vapor/vapor.git", from: "4.122.3"),
        .package(url: "https://github.com/vapor/jwt-kit.git", from: "5.8.0"),
        .package(url: "https://github.com/apple/swift-crypto.git", from: "5.1.1"),
        .package(url: "https://github.com/apple/swift-nio.git", from: "2.101.0"),
    ],
    targets: [
        .target(
            name: "OIDCKit",
            dependencies: [
                .product(name: "Vapor", package: "vapor"),
                .product(name: "JWTKit", package: "jwt-kit"),
                .product(name: "Crypto", package: "swift-crypto"),
                .product(name: "NIOCore", package: "swift-nio"),
            ],
            swiftSettings: swiftSettings
        ),
        .target(
            name: "OIDCKitTesting",
            dependencies: [
                .target(name: "OIDCKit"),
                .product(name: "JWTKit", package: "jwt-kit"),
                .product(name: "NIOConcurrencyHelpers", package: "swift-nio"),
            ],
            swiftSettings: swiftSettings
        ),
        .testTarget(
            name: "OIDCKitTests",
            dependencies: [
                .target(name: "OIDCKit"),
                .target(name: "OIDCKitTesting"),
                .product(name: "JWTKit", package: "jwt-kit"),
                .product(name: "Crypto", package: "swift-crypto"),
                .product(name: "Vapor", package: "vapor"),
            ],
            swiftSettings: swiftSettings
        ),
    ]
)

var swiftSettings: [SwiftSetting] {
    [
        .enableUpcomingFeature("ExistentialAny"),
        .enableUpcomingFeature("InternalImportsByDefault"),
        .enableUpcomingFeature("MemberImportVisibility"),
        .enableUpcomingFeature("InferIsolatedConformances"),
        .enableUpcomingFeature("ImmutableWeakCaptures"),
    ]
}
