import org.gradle.api.tasks.testing.logging.TestExceptionFormat
import org.gradle.api.tasks.testing.logging.TestLogEvent
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.tasks.KotlinCompile

plugins {
    alias(libs.plugins.kotlin.jvm) apply false
    alias(libs.plugins.ktlint) apply false
}

allprojects {
    group = "net.lapisphilosophorum"
    version = "0.17.0"

    repositories {
        mavenCentral()
        // jvm-libp2p (lapis-net-networking) is not published to Maven Central - declared here,
        // not just in that module's own build.gradle.kts, because it's exposed as an `api`
        // dependency: any module compiling against lapis-net-networking (e.g. lapis-net-cli)
        // needs to resolve it too. See https://github.com/libp2p/jvm-libp2p ("Adding as a
        // dependency") for the up-to-date list of mirrors - all three are required, not just
        // the first: jvm-libp2p's own transitive dependencies (java-multibase, noise-java) are
        // split across JitPack and the Consensys artifact server.
        // Each is scoped to only the group(s) it actually needs to serve, so a future dependency
        // added anywhere in this build can't silently resolve through - and get build-on-demand
        // compiled from an arbitrary GitHub repo by - JitPack in particular.
        maven("https://dl.cloudsmith.io/public/libp2p/jvm-libp2p/maven/") {
            content { includeGroup("io.libp2p") }
        }
        // com.github.peergos: Nabu (DHT + Bitswap, lapis-net-storage) and its own forked
        // jvm-libp2p (excluded - see lapis-net-storage/build.gradle.kts for why).
        // com.github.ipld: java-cid, transitive via java-multiaddr, used directly in Nabu's
        // public API (Cid). com.github.dnsjava: Nabu pins this JitPack-mirrored coordinate
        // rather than the native dnsjava:dnsjava Maven Central artifact.
        maven("https://jitpack.io") {
            content {
                includeGroup("com.github.multiformats")
                includeGroup("com.github.peergos")
                includeGroup("com.github.ipld")
                includeGroup("com.github.dnsjava")
            }
        }
        maven("https://artifacts.consensys.net/public/maven/maven/") {
            content { includeGroup("tech.pegasys") }
        }
    }
}

subprojects {
    apply(plugin = "org.jetbrains.kotlin.jvm")
    apply(plugin = "org.jlleitschuh.gradle.ktlint")

    dependencies {
        add("implementation", rootProject.libs.kotlin.logging)
        add("implementation", rootProject.libs.slf4j.api)

        add("testImplementation", rootProject.libs.kotest.runner.junit5)
        add("testImplementation", rootProject.libs.kotest.assertions.core)
    }

    tasks.withType<KotlinCompile>().configureEach {
        compilerOptions {
            jvmTarget.set(JvmTarget.JVM_25)
        }
    }

    extensions.configure<org.gradle.api.plugins.JavaPluginExtension> {
        toolchain {
            languageVersion.set(JavaLanguageVersion.of(25))
        }
    }

    tasks.withType<Test>().configureEach {
        useJUnitPlatform()
        // A failing test must say why in the CI log itself: the full cause chain, not just the first line.
        testLogging {
            events(TestLogEvent.FAILED)
            exceptionFormat = TestExceptionFormat.FULL
            showCauses = true
            showStackTraces = true
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// OPT-IN live Electrum suite (chain, karma, virtus). `check` never runs it and never touches the network: it only
// compiles the live sources (compileLiveTestKotlin) and lints them. Run it by hand:
//   ./gradlew clean liveElectrumTest -Plapis.live.electrum=true      (or LAPIS_LIVE_ELECTRUM=true)
// Each module keeps its live specs in src/liveTest, a source set associated with `main` so that it sees `internal`.
// See docs/running.adoc, "Live Electrum test suite (opt-in)".
// ---------------------------------------------------------------------------------------------------------------
val liveElectrumModules = listOf(":lapis-net-chain", ":lapis-net-karma", ":lapis-net-virtus")
val liveElectrumEnabled: Boolean =
    providers.gradleProperty("lapis.live.electrum").orNull == "true" ||
        providers.environmentVariable("LAPIS_LIVE_ELECTRUM").orNull == "true"

configure(liveElectrumModules.map { project(it) }) {
    val sourceSets = extensions.getByType<SourceSetContainer>()
    val main = sourceSets.getByName("main")
    val liveTest = sourceSets.create("liveTest")
    liveTest.compileClasspath += main.output
    liveTest.runtimeClasspath += liveTest.output + main.output
    configurations["liveTestImplementation"].extendsFrom(configurations["testImplementation"])
    configurations["liveTestRuntimeOnly"].extendsFrom(configurations["testRuntimeOnly"])
    extensions.configure<org.jetbrains.kotlin.gradle.dsl.KotlinJvmProjectExtension> {
        target.compilations
            .getByName("liveTest")
            .associateWith(target.compilations.getByName("main")) // sees `internal` of main
    }
    // FakeChain and friends are not needed by the live specs, but LiveElectrumSupport lives in chain's testFixtures
    dependencies { add("liveTestImplementation", testFixtures(project(":lapis-net-chain"))) }

    val liveElectrumTest =
        tasks.register<Test>("liveElectrumTest") {
            group = "verification"
            description = "OPT-IN: runs the chain code against real Electrum servers (-Plapis.live.electrum=true)."
            testClassesDirs = liveTest.output.classesDirs
            classpath = liveTest.runtimeClasspath
            useJUnitPlatform()
            maxParallelForks = 1
            systemProperty("lapis.live.electrum", liveElectrumEnabled.toString())
            for (name in listOf("discover", "discoverHeight", "servers", "capture")) {
                providers.gradleProperty("lapis.live.electrum.$name").orNull?.let {
                    systemProperty("lapis.live.electrum.$name", it)
                }
            }
            val reportDir = layout.buildDirectory.dir("live-electrum").get().asFile.path
            systemProperty("lapis.live.electrum.reportDir", reportDir)
            systemProperty("lapis.live.electrum.module", project.name)
            onlyIf("live Electrum tests are opt-in (-Plapis.live.electrum=true)") { liveElectrumEnabled }
            outputs.upToDateWhen { false }
            outputs.cacheIf { false }
            timeout.set(java.time.Duration.ofMinutes(20))
            testLogging {
                showStandardStreams = true
                events(TestLogEvent.PASSED, TestLogEvent.SKIPPED, TestLogEvent.FAILED)
            }
        }
    // compile-only guard against rot; never executes anything
    tasks.named("check") { dependsOn("compileLiveTestKotlin") }
}
// never two modules talking to the same servers at once
project(":lapis-net-karma").tasks.named("liveElectrumTest") { mustRunAfter(":lapis-net-chain:liveElectrumTest") }
project(":lapis-net-virtus").tasks.named("liveElectrumTest") { mustRunAfter(":lapis-net-karma:liveElectrumTest") }
tasks.register("liveElectrumTest") {
    group = "verification"
    description = "OPT-IN live suite against real Bitcoin Electrum servers; see docs/running.adoc."
    dependsOn(liveElectrumModules.map { "$it:liveElectrumTest" })
}
