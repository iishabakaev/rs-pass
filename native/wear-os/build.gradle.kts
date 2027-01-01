plugins {
    id("com.android.application") version "9.3.1"
}

android {
    namespace = "dev.rs_pass.watch"
    compileSdk = 36

    defaultConfig {
        applicationId = "dev.rs_pass.watch"
        minSdk = 30
        targetSdk = 36
        versionCode = providers.gradleProperty("rsPassWearVersionCode").orElse("1").get().toInt()
        versionName = providers.gradleProperty("rsPassWearVersion").orElse("0.1.0").get()
    }

    sourceSets.named("main") {
        assets.srcDir("../../crates/generator/data")
    }
}
