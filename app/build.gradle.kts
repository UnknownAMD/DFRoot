import java.util.Properties

plugins {
    id("com.android.application")
}

val signingProps = Properties()
val signingPropsFile = rootProject.file("signing.properties")
if (signingPropsFile.exists()) signingProps.load(signingPropsFile.inputStream())

android {
    namespace = "dw.root"
    compileSdk = 37

    buildFeatures {
        buildConfig = true
    }

    defaultConfig {
        applicationId = "dw.root"
        minSdk = 32
        targetSdk = 37
        versionCode = 408
        versionName = "4.8"

        ndk {
            abiFilters += listOf("arm64-v8a")
        }
    }

    signingConfigs {
        /* fixed project debug key so CI builds are always upgrade-installable.
         * public test key, not a security credential. */
        create("dwdebug") {
            storeFile = rootProject.file("debug.keystore")
            storePassword = "dwroot123"
            keyAlias = "dwroot"
            keyPassword = "dwroot123"
        }
        if (signingPropsFile.exists()) {
            create("release") {
                storeFile = file(signingProps.getProperty("KEYSTORE_FILE"))
                storePassword = signingProps.getProperty("KEYSTORE_PASSWORD")
                keyAlias = signingProps.getProperty("KEY_ALIAS")
                keyPassword = signingProps.getProperty("KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        debug {
            isDebuggable = true
            signingConfig = signingConfigs.getByName("dwdebug")
        }
        release {
            if (signingPropsFile.exists())
                signingConfig = signingConfigs.getByName("release")
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }

    lint {
        checkReleaseBuilds = false
    }

    /* DWRoot uses prebuilt statically-linked aarch64 binaries produced by
     * device/build.sh (no NDK required):
     *   app/src/main/jniLibs/arm64-v8a/libdwroot.so    - exploit driver
     *   app/src/main/jniLibs/arm64-v8a/libbootstrap.so - post-insmod bootstrap
     */

    packaging {
        jniLibs {
            useLegacyPackaging = true
        }
    }
}

androidComponents {
    onVariants { variant ->
        variant.outputs.forEach { output ->
            output.outputFileName.set(output.versionName.map { vn -> "DWRoot_${vn}.apk" })
        }
    }
}

dependencies {
    implementation("androidx.core:core:1.15.0")
}
