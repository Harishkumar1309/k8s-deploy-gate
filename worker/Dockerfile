FROM maven:3.10.2-eclipse-temurin-27 AS build
ARG TARGETARCH
WORKDIR /app
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends curl ca-certificates && rm -rf /var/lib/apt/lists/* \
  && ARCH="${TARGETARCH:-$(dpkg --print-architecture)}" \
  && curl -fsSL -o /usr/local/bin/kubectl "https://dl.k8s.io/release/v1.33.0/bin/linux/${ARCH}/kubectl" \
  && chmod 0755 /usr/local/bin/kubectl
COPY . .
RUN mvn -B --no-transfer-progress package

FROM eclipse-temurin:25-jre
COPY --from=build /usr/local/bin/kubectl /usr/local/bin/kubectl
COPY --from=build /app/target/worker.jar /worker.jar
USER 10001
ENTRYPOINT ["java","-jar","/worker.jar"]
