// 白洞DoH 工程设置（第一批）
pluginManagement {
    repositories {
        google()            // AGP（com.android.application）发布在 Google Maven
        mavenCentral()      // Kotlin 插件发布在这里
        gradlePluginPortal()// 兜底
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.PREFER_SETTINGS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "BaidongDoh"
include(":app")
