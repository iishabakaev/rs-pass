buildscript {
    repositories {
        google()
        mavenCentral()
    }
    dependencies {
        classpath("com.android.tools.build:gradle:9.3.1")
        classpath("org.jetbrains.kotlin:kotlin-gradle-plugin:2.2.10")
    }
}

// rustls-platform-verifier's Kotlin part ships as a Maven repo inside its crate; `cargo metadata`
// finds it (docs/tech/mobile.md § Layout).
val rustlsPlatformVerifierMaven: String by lazy {
    val json = providers.exec {
        commandLine(
            "cargo", "metadata", "--format-version", "1", "--filter-platform", "aarch64-linux-android",
            "--manifest-path", rootDir.resolve("../../Cargo.toml").path,
        )
    }.standardOutput.asText.get()
    @Suppress("UNCHECKED_CAST")
    val packages = (groovy.json.JsonSlurper().parseText(json) as Map<String, Any>)["packages"] as List<Map<String, Any>>
    val manifest = packages.first { it["name"] == "rustls-platform-verifier-android" }["manifest_path"] as String
    File(File(manifest).parentFile, "maven").path
}

allprojects {
    repositories {
        google()
        mavenCentral()
        maven { url = uri(rustlsPlatformVerifierMaven) }
    }
}

tasks.register("clean").configure {
    delete("build")
}

