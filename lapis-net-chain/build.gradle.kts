// lapis-net-chain: read-only access to the Bitcoin chain through operator-configured Electrum servers, plus
// the pure verification functions (block headers, proof of work, merkle paths) used to check on-chain LTR
// proofs (lapis-net-virtus) and Karma time anchors (lapis-net-karma). This is the only module that opens a
// connection to an Electrum server: one own, strictly bounded line-based JSON-RPC client (optionally through
// SOCKS), with no third-party Electrum library.
//
// lapis-net-identity is `api` because Secp256k1PublicKey appears in BitcoinAddressDerivation's signatures.
// bitcoin-kmp (0.33.0) is `implementation`: its types never appear in this module's public API.
dependencies {
    implementation(project(":lapis-net-core"))
    api(project(":lapis-net-identity"))
    implementation(rootProject.libs.bitcoin.kmp)
    implementation(rootProject.libs.kotlinx.serialization.json)
}
