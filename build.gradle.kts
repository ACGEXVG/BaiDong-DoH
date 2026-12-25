// 白洞DoH 根构建脚本（第一批）
// 插件版本在这里钉死，app/build.gradle.kts 里只写 id 不写版本。
// compileSdk 36 需要 AGP 8.9.1+，故钉 8.9.2（要求 Gradle 8.11.1+）；
// Kotlin 钉 2.0.21（与沙箱编译闸门同版本）。
plugins {
    id("com.android.application") version "8.9.2" apply false
    id("org.jetbrains.kotlin.android") version "2.0.21" apply false
}
