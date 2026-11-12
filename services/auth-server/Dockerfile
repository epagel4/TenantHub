# syntax=docker/dockerfile:1
# Build a partir da raiz do repo: docker build -f services/auth-server/Dockerfile .
FROM eclipse-temurin:21-jdk-alpine AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/root/.gradle,sharing=locked \
    ./gradlew :services:auth-server:bootJar --no-daemon -q \
 && java -Djarmode=tools -jar services/auth-server/build/libs/auth-server.jar extract --layers --launcher --destination /app
# JRE mínima: só os módulos que Spring Boot, Nimbus e o driver do Postgres usam
RUN jlink --add-modules java.base,java.desktop,java.instrument,java.logging,java.management,java.naming,java.net.http,java.prefs,java.rmi,java.scripting,java.security.jgss,java.security.sasl,java.sql,java.transaction.xa,java.xml,jdk.crypto.ec,jdk.management,jdk.naming.dns,jdk.unsupported,jdk.zipfs \
      --strip-debug --no-man-pages --no-header-files --compress=zip-6 --output /jre

# Runtime: Alpine com suporte ativo; apk upgrade traz correções publicadas depois da tag (Trivy).
FROM alpine:3.22.7
RUN apk upgrade --no-cache
RUN addgroup -S -g 1001 app && adduser -S -u 1001 -G app app
ENV JAVA_HOME=/opt/jre PATH=/opt/jre/bin:$PATH
COPY --from=build /jre /opt/jre
WORKDIR /app
COPY --from=build /app/dependencies/ ./
COPY --from=build /app/spring-boot-loader/ ./
COPY --from=build /app/snapshot-dependencies/ ./
COPY --from=build /app/application/ ./
USER 1001
EXPOSE 9000
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75", "org.springframework.boot.loader.launch.JarLauncher"]
