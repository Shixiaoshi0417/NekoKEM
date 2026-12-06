plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

val releaseSigningEnvironment = mapOf(
    "storeFile" to providers.environmentVariable("NEKOKEM_RELEASE_STORE_FILE").orNull,
    "storePassword" to providers.environmentVariable("NEKOKEM_RELEASE_STORE_PASSWORD").orNull,
    "keyAlias" to providers.environmentVariable("NEKOKEM_RELEASE_KEY_ALIAS").orNull,
    "keyPassword" to providers.environmentVariable("NEKOKEM_RELEASE_KEY_PASSWORD").orNull,
)
val releaseTaskRequested = gradle.startParameter.taskNames.any {
    it.contains("release", ignoreCase = true)
}
val missingReleaseSigningValues = releaseSigningEnvironment
    .filterValues { it.isNullOrBlank() }
    .keys
val releaseSigningConfigured = missingReleaseSigningValues.isEmpty()
// Release CI builds the APK without signing material and signs it in a
// separate job (.github/scripts/sign_android_release.py).
val unsignedRelease = providers.gradleProperty("nekokemUnsignedRelease").orNull == "true"

if (unsignedRelease && releaseSigningEnvironment.values.any { !it.isNullOrBlank() }) {
    throw GradleException("Unsigned release builds must not receive signing credentials")
}
if (releaseTaskRequested && !releaseSigningConfigured && !unsignedRelease) {
    throw GradleException(
        "Release signing requires environment variables: " +
            "NEKOKEM_RELEASE_STORE_FILE, NEKOKEM_RELEASE_STORE_PASSWORD, " +
            "NEKOKEM_RELEASE_KEY_ALIAS, NEKOKEM_RELEASE_KEY_PASSWORD " +
            "(missing: ${missingReleaseSigningValues.joinToString()})",
    )
}

val emulatorTest = providers.gradleProperty("nekokemEmulatorTest").orNull == "true"
if (emulatorTest && releaseTaskRequested) {
    throw GradleException("Emulator test ABI cannot be used for release builds")
}
// Device tests against an R8-minified, non-debuggable build that uses the
// release rules; it exists only for the emulator ABI and is never published.
val minifiedTest = providers.gradleProperty("nekokemMinifiedTest").orNull == "true"
if (minifiedTest && !emulatorTest) {
    throw GradleException("Minified device tests require -PnekokemEmulatorTest=true")
}

android {
    namespace = "com.shixiaoshi0417.nekokem"
    // Compose 1.13 requires the Android 37.1 platform to compile against;
    // targetSdk and minSdk are unaffected.
    compileSdk = 37
    compileSdkMinor = 1
    ndkVersion = "28.2.13676358"

    defaultConfig {
        applicationId = "com.shixiaoshi0417.nekokem"
        minSdk = 26
        targetSdk = 36
        versionCode = 19
        versionName = "6.1.0"
        testInstrumentationRunner =
            "com.shixiaoshi0417.nekokem.TemporaryKeyInstrumentation"

        ndk {
            abiFilters += if (emulatorTest) "x86_64" else "arm64-v8a"
        }

        externalNativeBuild {
            cmake {
                arguments += "-DANDROID_STL=c++_static"
                if (emulatorTest) arguments += "-DNEKOKEM_EMULATOR_TEST=ON"
            }
        }
    }

    signingConfigs {
        if (releaseSigningConfigured) {
            create("release") {
                storeFile = file(requireNotNull(releaseSigningEnvironment["storeFile"]))
                storePassword = requireNotNull(releaseSigningEnvironment["storePassword"])
                keyAlias = requireNotNull(releaseSigningEnvironment["keyAlias"])
                keyPassword = requireNotNull(releaseSigningEnvironment["keyPassword"])
            }
        }
    }

    buildTypes {
        release {
            if (releaseSigningConfigured) {
                signingConfig = signingConfigs.getByName("release")
            }
            isMinifyEnabled = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
        }
        if (minifiedTest) {
            create("minified") {
                initWith(getByName("release"))
                signingConfig = signingConfigs.getByName("debug")
                proguardFiles("proguard-device-tests.pro")
                matchingFallbacks += "release"
            }
        }
    }

    if (minifiedTest) testBuildType = "minified"

    testOptions {
        unitTests.isIncludeAndroidResources = true
        unitTests.all {
            // Robolectric fetches its Android runtime jars when the tests run, outside
            // Gradle's cache; Maven Central answers shared CI runners with HTTP 429.
            // Google's mirror of Maven Central serves the same artifacts.
            it.systemProperty(
                "robolectric.dependency.repo.url",
                "https://maven-central.storage-download.googleapis.com/maven2",
            )
            it.testLogging {
                events("passed", "failed", "skipped")
                exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
            }
        }
    }

    buildFeatures {
        compose = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
        }
    }

    packaging {
        jniLibs {
            useLegacyPackaging = false
        }
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }
}

androidComponents {
    beforeVariants(selector().withBuildType("release")) { variant ->
        if (emulatorTest) variant.enable = false
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

dependencies {
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.robolectric:robolectric:4.18.1")
    // Renders the password dialogs off device: they are secure windows, so
    // device screenshots come out blank.
    testImplementation(platform("androidx.compose:compose-bom:2026.12.00"))
    testImplementation("androidx.compose.ui:ui-test-junit4")
    debugImplementation("androidx.compose.ui:ui-test-manifest")

    implementation(platform("androidx.compose:compose-bom:2026.12.00"))
    implementation("androidx.activity:activity-compose:1.13.0")
    // Material 3 Expressive components; the BOM pins material3 1.5.
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.ui:ui")
    // Filled and outlined tab icons for the Material navigation bar.
    implementation("androidx.compose.material:material-icons-core")
    implementation("androidx.compose.ui:ui-tooling-preview")
    // MIUIX interface style: components, icons, dropdown preferences, and the
    // backdrop blur and lens shaders behind the floating liquid glass bar.
    implementation("top.yukonga.miuix.kmp:miuix-ui-android:0.9.4")
    implementation("top.yukonga.miuix.kmp:miuix-icons-android:0.9.4")
    implementation("top.yukonga.miuix.kmp:miuix-preference-android:0.9.4")
    implementation("top.yukonga.miuix.kmp:miuix-blur-android:0.9.4")
    // Fingerprint QR codes: ZXing draws and reads them; CameraX supplies the
    // camera frames for scanning. Neither needs Google Play services.
    implementation("com.google.zxing:core:3.5.4")
    implementation("androidx.camera:camera-camera2:1.7.0")
    implementation("androidx.camera:camera-lifecycle:1.7.0")
    implementation("androidx.camera:camera-view:1.7.0")
    // Saves and fills the private-key password through the system Credential
    // Manager (Android 14 and later). The Play services bridge for older
    // versions is left out, so this does not need Google Play services either.
    implementation("androidx.credentials:credentials:1.6.0")

    debugImplementation("androidx.compose.ui:ui-tooling")
}
