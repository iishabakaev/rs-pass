import org.jetbrains.kotlin.gradle.dsl.JvmTarget

// Android side of the Tauri plugin `rs-pass` and the autofill providers (docs/tech/mobile.md).
plugins {
    id("com.android.library")
    id("org.jetbrains.kotlin.android")
}

// UniFFI Kotlin bindings of crates/ffi: `mise run mobile:ffi:bindings`.
val uniffiDir = layout.projectDirectory.dir("build/generated/uniffi")
val providerEventsDev = providers.gradleProperty("rsPassProviderEventsDev").orNull == "true"

android {
    namespace = "dev.rs_pass.autofill"
    compileSdk = 36

    defaultConfig {
        minSdk = 26
        consumerProguardFiles("consumer-rules.pro")
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    sourceSets {
        getByName("main").java.srcDir(uniffiDir)
        getByName("release").java.srcDir("src/providerEventsDisabled/java")
        if (providerEventsDev) {
            getByName("androidTest").java.srcDir("src/providerEventsTest/java")
        }
        getByName("debug").apply {
            if (providerEventsDev) {
                java.srcDir("src/providerEventsDev/java")
                res.srcDir("src/providerEventsDev/res")
                manifest.srcFile("src/providerEventsDev/AndroidManifest.xml")
            } else {
                java.srcDir("src/providerEventsDisabled/java")
            }
        }
    }

    // `mise run mobile:android:lint`: findings present when the task was added are in the
    // baseline; anything new (e.g. MissingTranslation) fails.
    lint {
        baseline = file("lint-baseline.xml")
    }
}

kotlin {
    compilerOptions {
        jvmTarget = JvmTarget.JVM_17
    }
}

tasks.named("preBuild") {
    val bindings = uniffiDir.dir("dev/rs_pass/ffi").asFile
    doFirst {
        if (!bindings.isDirectory) {
            throw GradleException("UniFFI bindings missing: run `mise run mobile:ffi:bindings`")
        }
    }
}

dependencies {
    val cameraVersion = "1.7.0"
    implementation("androidx.core:core-ktx:1.17.0")
    implementation("androidx.appcompat:appcompat:1.7.1")
    implementation("androidx.biometric:biometric:1.1.0")
    implementation("androidx.camera:camera-camera2:$cameraVersion")
    implementation("androidx.camera:camera-view:$cameraVersion")
    implementation("androidx.credentials:credentials:1.6.0")
    if (providerEventsDev) {
        debugImplementation("androidx.credentials.providerevents:providerevents:1.0.0-beta01")
        debugImplementation("androidx.credentials.providerevents:providerevents-play-services:1.0.0-beta01")
        debugImplementation("com.google.android.gms:play-services-basement:18.9.0")
    }
    implementation("com.google.zxing:core:3.5.4")
    implementation("net.java.dev.jna:jna:5.19.1@aar")
    implementation(project(":tauri-android"))

    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("androidx.test:core:1.7.0")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
}
