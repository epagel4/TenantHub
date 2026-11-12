pluginManagement { includeBuild("build-logic") }

dependencyResolutionManagement { repositories { mavenCentral() } }

rootProject.name = "tenanthub"

include("services:auth-server", "services:core-service")
