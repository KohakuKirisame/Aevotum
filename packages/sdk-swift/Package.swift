// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "Aevotum",
    products: [.library(name: "Aevotum", targets: ["Aevotum"])],
    targets: [
        .systemLibrary(name: "CAevotum", pkgConfig: "aevotum"),
        .target(name: "Aevotum", dependencies: ["CAevotum"])
    ]
)
