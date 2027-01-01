import org.jetbrains.kotlin.gradle.dsl.JvmTarget

// Autofill E2E (docs/tech/mobile.md § End-to-end test): a plain login screen and the
// UiAutomator test that fills it from rs-pass. Self-instrumenting; rs-pass is installed apart.
plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "dev.rs_pass.e2e"
    compileSdk = 36

    defaultConfig {
        applicationId = "dev.rs_pass.e2e"
        minSdk = 26
        targetSdk = 36
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

kotlin {
    compilerOptions {
        jvmTarget = JvmTarget.JVM_17
    }
}

dependencies {
    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("androidx.test:core:1.7.0")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
    androidTestImplementation("androidx.test.uiautomator:uiautomator:2.4.0")
}
