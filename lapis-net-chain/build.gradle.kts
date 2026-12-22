// src/liveTest: the opt-in live Electrum suite (not part of `check`, only compiled); see the root build.
// lapis-net-chain: read-only access to the Bitcoin chain through operator-configured Electrum servers, plus
// the pure verification functions (block headers, proof of work, merkle paths) used to check on-chain LTR
// proofs (lapis-net-virtus) and Karma time anchors (lapis-net-karma). This is the only module that opens a
// connection to an Electrum server: one own, strictly bounded line-based JSON-RPC client (optionally through
// SOCKS), with no third-party Electrum library.
//
// lapis-net-identity is `api` because Secp256k1PublicKey appears in BitcoinAddressDerivation's signatures.
// bitcoin-kmp (0.33.0) is `implementation`: its types never appear in this module's public API.
//
// java-test-fixtures (the second module to use it, after lapis-net-dm): FakeChain and FakeElectrumRpc let the
// Karma anchor verifier (lapis-net-karma) be tested against a miniature, self-consistent chain without any
// network. The fixtures mine headers at EASY_BITS, so a test chain costs milliseconds.
plugins {
    id("java-test-fixtures")
}

dependencies {
    implementation(project(":lapis-net-core"))
    api(project(":lapis-net-identity"))
    implementation(rootProject.libs.bitcoin.kmp)
    implementation(rootProject.libs.kotlinx.serialization.json)
    // the opt-in live suite (src/liveTest of chain, karma, virtus) gates itself with kotest's Condition
    testFixturesApi(rootProject.libs.kotest.runner.junit5)
}
