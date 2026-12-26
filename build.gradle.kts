// 白洞DoH 模块构建配置（第一批）
// 插件版本钉在根 build.gradle.kts（apply false），这里只声明 id 不写版本。
// JVM 目标钉 1.8＝AGP 默认值，Java/Kotlin 必须一致，否则报 Inconsistent JVM-target。
plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.baidongdoh.pioneer"
    compileSdk = 36

    buildFeatures {
        buildConfig = true
    }

    defaultConfig {
        // 【2026-12-15 改】独立包名 com.baidongdoh.pioneer：与白洞正式版（com.baidongdoh）互不覆盖，可共存；
        // 【版本号段隔离】白洞主线 vc45/46/47 已被 3.5/3.6/3.7 占用，先锋版从 100 起步，
        // 与白洞主线（44 起步递增）永不相撞，双向覆盖安装都不再报 -25
        applicationId = "com.baidongdoh.pioneer"
        minSdk = 36
        targetSdk = 36
        versionCode = 124
        versionName = "3.6.20-pioneer"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_1_8
        targetCompatibility = JavaVersion.VERSION_1_8
    }

    kotlinOptions {
        jvmTarget = "1.8"
    }

    buildTypes {
        release {
            // 不启用 R8 混淆（用户定版）。
            isMinifyEnabled = false
        }
    }
}

// 零外部依赖：全部走系统 API（线程 + SSLSocket + 系统通知）。
dependencies {}
