plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

android {
    namespace = "com.umut.agtarayici"
    compileSdk = 37

    defaultConfig {
        applicationId = "com.umut.agtarayici"
        minSdk = 26
        // Android 13 SELinux: targetSdk 30-31 -> untrusted_app_30 (komşu tablosu açık), 32+ -> untrusted_app (kapalı).
        // Bu yüzden 31; Ning de aynı nedenle 31 kullanıyor. Cihazda doğrulandı: 32 hâlâ engelleniyor.
        // Uygulama Play'e değil yalnızca kendi cihazlarımıza kurulduğu için Play'in hedef şartı geçerli değil.
        targetSdk = 31
        versionCode = 6
        versionName = "1.0.5"
    }

    // Diğer kişisel uygulamalarla aynı anahtar (~/.android/debug.keystore); sonraki sürümler üstüne kurulur.
    signingConfigs {
        create("release") {
            storeFile = file(System.getProperty("user.home") + "/.android/debug.keystore")
            storePassword = "android"
            keyAlias = "androiddebugkey"
            keyPassword = "android"
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            signingConfig = signingConfigs.getByName("release")
        }
    }

    lint {
        // Yukarıdaki bilinçli targetSdk seçimi; Play'e yüklenmeyen uygulamada release derlemesini durdurmasın.
        disable += "ExpiredTargetSdkVersion"
    }

    buildFeatures {
        compose = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.graphics)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.material.icons.extended)
    implementation(libs.kotlinx.coroutines.android)
    testImplementation(libs.junit)
}
