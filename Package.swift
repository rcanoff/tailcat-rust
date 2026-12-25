// swift-tools-version: 6.0
import PackageDescription

// `just apple-prepare` pins the final signed archive before the release is tagged.
let version = "0.2.2"
let checksum = "b7838b6888ad093a10533edbca2745dd48086c228baadd4813b9591df124c0e4"
let download = "https://github.com/rcanoff/tailcat-rust/releases/download/v\(version)"

let package = Package(
  name: "Tailcat",
  platforms: [.iOS(.v16), .macOS(.v13)],
  products: [.library(name: "Tailcat", targets: ["Tailcat"])],
  targets: [
    .binaryTarget(name: "CTailcat", url: "\(download)/CTailcat.xcframework.zip", checksum: checksum),
    .target(
      name: "Tailcat",
      dependencies: ["CTailcat"],
      path: "apple/Sources/Tailcat",
      resources: [
        .copy("../../../LICENSE"), .copy("../../../THIRD_PARTY_NOTICES.md"),
        .copy("../../../DEPENDENCY_LICENSES.txt"), .copy("../../../ffi/BINDING_LICENSES.txt")
      ],
      linkerSettings: [
        .linkedFramework("CoreFoundation"), .linkedFramework("Foundation"),
        .linkedFramework("Security"), .linkedFramework("SystemConfiguration")
      ]
    ),
    .testTarget(name: "TailcatTests", dependencies: ["Tailcat"], path: "apple/Tests/TailcatTests")
  ]
)
