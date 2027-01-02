plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

// Версия из тега/CI (VERSION_NAME) или 1.3.0 по умолчанию.
val versionNameValue: String = System.getenv("VERSION_NAME")?.takeIf { it.isNotBlank() } ?: "1.3.0"

fun semverCode(v: String): Int {
    val parts = v.substringBefore('-').split('.').mapNotNull { it.toIntOrNull() }
    val major = parts.getOrElse(0) { 1 }
    val minor = parts.getOrElse(1) { 0 }
    val patch = parts.getOrElse(2) { 0 }
    return major * 1_000_000 + minor * 1_000 + patch
}

// Подпись release: 4 переменные окружения (совместимо с .github/workflows/release.yml).
// Имена локальных переменных отличаются от свойств SigningConfig, чтобы не было самоприсваивания.
val envKeystorePath: String? = System.getenv("ANDROID_KEYSTORE_PATH")?.takeIf { it.isNotBlank() }
val envKeystorePassword: String? = System.getenv("ANDROID_KEYSTORE_PASSWORD")
val envKeyAlias: String? = System.getenv("ANDROID_KEY_ALIAS")
val envKeyPassword: String? = System.getenv("ANDROID_KEY_PASSWORD")
val hasReleaseKeystore = envKeystorePath != null && file(envKeystorePath).exists()

android {
    namespace = "com.thodstein.vaultcore"
    compileSdk = 35
    buildToolsVersion = "35.0.0"

    defaultConfig {
        applicationId = "com.thodstein.vaultcore"
        minSdk = 29
        targetSdk = 35
        versionCode = semverCode(versionNameValue)
        versionName = versionNameValue
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        // 0 зависимостей от Google Play Services; OCR-модели вшиваются в APK (assets/ocr).
        vectorDrawables.useSupportLibrary = true
    }

    signingConfigs {
        if (hasReleaseKeystore) {
            create("release") {
                storeFile = file(envKeystorePath!!)
                storePassword = envKeystorePassword
                keyAlias = envKeyAlias
                keyPassword = envKeyPassword
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            if (hasReleaseKeystore) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
        debug {
            applicationIdSuffix = ".debug"
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
    buildFeatures {
        compose = true
        buildConfig = true
    }
    packaging {
        resources {
            excludes += setOf("/META-INF/{AL2.0,LGPL2.1}", "/META-INF/DEPENDENCIES")
        }
    }
    lint {
        abortOnError = false
        checkReleaseBuilds = false
    }
    testOptions {
        unitTests.isReturnDefaultValues = true
    }
}

dependencies {
    // UniFFI binding (сгенерирован из core-rust)
    implementation("net.java.dev.jna:jna:5.14.0@aar")

    val composeBom = platform("androidx.compose:compose-bom:2024.12.01")
    implementation(composeBom)
    androidTestImplementation(composeBom)
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.7")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    debugImplementation("androidx.compose.ui:ui-tooling")

    // Биометрия: BiometricPrompt + AndroidKeyStore CryptoObject
    implementation("androidx.biometric:biometric:1.1.0")
    // Credential Manager API (Passkeys, KPEX_PASSKEY_*) — с рантайм-проверкой доступности
    implementation("androidx.credentials:credentials:1.3.0")
    // Медиа: Media3 ExoPlayer (EncryptedVcmDataSource)
    implementation("androidx.media3:media3-exoplayer:1.5.0")
    implementation("androidx.media3:media3-ui:1.5.0")
    // Камера: CameraX ImageAnalysis (офлайн-OCR) + Recorder (защищённая камера в .vcm)
    implementation("androidx.camera:camera-core:1.4.1")
    implementation("androidx.camera:camera-camera2:1.4.1")
    implementation("androidx.camera:camera-lifecycle:1.4.1")
    implementation("androidx.camera:camera-view:1.4.1")
    implementation("androidx.camera:camera-video:1.4.1")
    // EXIF-ориентация при импорте фото (перекодирование в WebP очищает EXIF/GPS)
    implementation("androidx.exifinterface:exifinterface:1.3.7")
    // Офлайн OCR: ONNX Runtime Mobile (PP-OCRv4 из assets/ocr, без GMS)
    implementation("com.microsoft.onnxruntime:onnxruntime-android:1.20.0")
    // QR/штрихкоды: zxing core (без GMS)
    implementation("com.google.zxing:core:3.5.3")
    // Документы/FileProvider для обновлений и экспорта
    implementation("androidx.core:core-ktx:1.15.0")
    // Фоновая синхронизация (WorkManager, без GMS)
    implementation("androidx.work:work-runtime-ktx:2.9.1")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
}
