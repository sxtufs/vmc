import java.util.Properties

plugins {
    id("com.android.application")
}

// Version identity comes from the nearest vX.Y.Z tag so a build is traceable to
// a commit. Without git (source tarball) or a matching tag it falls back to 1.0.0.
val gitVersionName: String = run {
    val tag = try {
        providers.exec {
            commandLine("git", "describe", "--tags", "--match", "v[0-9]*", "--abbrev=0")
            isIgnoreExitValue = true
        }.standardOutput.asText.get().trim()
    } catch (_: Exception) {
        ""
    }
    tag.removePrefix("v").takeIf { Regex("""\d+\.\d+\.\d+""").matches(it) } ?: "1.0.0"
}
val gitVersionCode: Int = gitVersionName.split('.').let { (major, minor, patch) ->
    major.toInt() * 10_000 + minor.toInt() * 100 + patch.toInt()
}

// Release signing material is never committed: CI passes VMP_KEYSTORE_* variables
// (or a local keystore.properties, gitignored). Without them the release build
// still runs and produces an unsigned APK.
val keystoreProperties = Properties().apply {
    val file = rootProject.file("keystore.properties")
    if (file.exists()) file.inputStream().use { load(it) }
}
fun signingValue(property: String, env: String): String? =
    keystoreProperties.getProperty(property)?.takeIf { it.isNotEmpty() }
        ?: System.getenv(env)?.takeIf { it.isNotEmpty() }

val releaseStoreFile = signingValue("storeFile", "VMP_KEYSTORE_PATH")
val releaseStorePassword = signingValue("storePassword", "VMP_KEYSTORE_PASSWORD")
val releaseKeyAlias = signingValue("keyAlias", "VMP_KEY_ALIAS")
val releaseKeyPassword = signingValue("keyPassword", "VMP_KEY_PASSWORD") ?: releaseStorePassword
val hasReleaseSigning =
    releaseStoreFile != null && releaseStorePassword != null && releaseKeyAlias != null

android {
    namespace = "com.vmp.packer"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.vmp.packer"
        minSdk = 26
        targetSdk = 36
        versionCode = gitVersionCode
        versionName = gitVersionName
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    signingConfigs {
        if (hasReleaseSigning) {
            create("release") {
                storeFile = rootProject.file(releaseStoreFile!!)
                storePassword = releaseStorePassword
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeyPassword
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            if (hasReleaseSigning) signingConfig = signingConfigs.getByName("release")
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
            excludes += "/META-INF/LICENSE.md"
            excludes += "/META-INF/NOTICE.md"
            excludes += "/META-INF/versions/*/OSGI-INF/MANIFEST.MF"
            excludes += "/META-INF/OSGI-INF/MANIFEST.MF"
            excludes += "/META-INF/versions/*/module-info.class"
            excludes += "/META-INF/module-info.class"
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

dependencyLocking {
    lockAllConfigurations()
}

dependencies {
    implementation("androidx.core:core-ktx:1.18.0")
    implementation("androidx.appcompat:appcompat:1.8.0")
    implementation("com.google.android.material:material:1.14.0")
    implementation("androidx.activity:activity-ktx:1.13.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.11.0")
    implementation("com.android.tools.smali:smali-dexlib2:3.0.10")
    implementation("com.google.guava:guava:33.8.0-android")
    implementation("com.android.tools.build:apksig:9.4.1")
    implementation("org.bouncycastle:bcprov-jdk18on:1.87")
    implementation("org.bouncycastle:bcpkix-jdk18on:1.87")

    testImplementation("junit:junit:4.13.2")

    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("androidx.test:rules:1.7.0")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
}
