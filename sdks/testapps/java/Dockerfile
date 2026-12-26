# The same shop as a servlet on Tomcat and in Spring Boot.
FROM maven:3-eclipse-temurin-17 AS build
COPY java /sdk
RUN mvn -q -B -f /sdk/pom.xml package -DskipTests
COPY testapps/java /app
RUN mvn -q -B -f /app/pom.xml package && java -jar /app/target/shop.jar /payload

FROM eclipse-temurin:17-jre
COPY --from=build /sdk/target/kestiro-protect.jar /app/target/shop.jar /app/
COPY --from=build /payload /payload
CMD ["java", "-javaagent:/app/kestiro-protect.jar", "-jar", "/app/shop.jar"]
