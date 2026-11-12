pluginManagement { includeBuild("build-logic") }

dependencyResolutionManagement { repositories { mavenCentral() } }

rootProject.name = "tenanthub"

include("libs:policy", "services:auth-server", "services:core-service", "services:gateway")
