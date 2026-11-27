FROM maven:3.9.9-eclipse-temurin-21 AS builder
WORKDIR /build
COPY services/java-gateway/pom.xml .
COPY services/java-gateway/src ./src
RUN mvn -q -DskipTests package

FROM eclipse-temurin:21-jre-alpine
WORKDIR /app
COPY --from=builder /build/target/custodyshield-gateway-1.0.0.jar app.jar
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "app.jar"]
