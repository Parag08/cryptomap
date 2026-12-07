plugins {
    kotlin("jvm") version "1.9.22"
}

val bcVersion = "1.79"

dependencies {
    implementation("org.bouncycastle:bcprov-jdk18on:1.79")
    implementation("org.bouncycastle:bcpkix-jdk18on:$bcVersion")
    implementation(group = "com.nimbusds", name = "nimbus-jose-jwt", version = "9.37")
    implementation(libs.jackson)
    testImplementation(kotlin("test")) // testImplementation("org.bouncycastle:bcprov-jdk15on:1.60")
}
