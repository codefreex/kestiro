plugins {
    kotlin("jvm") version "2.0.21"
    id("org.jetbrains.intellij.platform") version "2.2.1"
}

group = "io.kestiro"
version = "0.1.0"

repositories {
    mavenCentral()
    intellijPlatform { defaultRepositories() }
}

dependencies {
    intellijPlatform {
        intellijIdeaCommunity("2024.3")
        bundledPlugin("com.intellij.modules.platform")
    }
}

kotlin { jvmToolchain(17) }

intellijPlatform {
    pluginConfiguration {
        id = "io.kestiro.jetbrains"
        name = "Kestiro"
        version = project.version.toString()
    }
}
