FROM maven:3.10.2-eclipse-temurin-27 AS build
ARG TARGETARCH
WORKDIR /app
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends curl ca-certificates tar && rm -rf /var/lib/apt/lists/* \
  && ARCH="${TARGETARCH:-$(dpkg --print-architecture)}" \
  && curl -fsSL "https://get.helm.sh/helm-v3.17.0-linux-${ARCH}.tar.gz" | tar -xz -C /tmp \
  && mv "/tmp/linux-${ARCH}/helm" /usr/local/bin/helm \
  && chmod 0755 /usr/local/bin/helm \
  && rm -rf "/tmp/linux-${ARCH}" \
  && curl -fsSL "https://github.com/kubernetes-sigs/kustomize/releases/download/kustomize%2Fv5.6.0/kustomize_v5.6.0_linux_${ARCH}.tar.gz" | tar -xz -C /usr/local/bin kustomize \
  && chmod 0755 /usr/local/bin/kustomize
COPY . .
RUN mvn -B --no-transfer-progress package

FROM eclipse-temurin:25-jre
COPY --from=build /usr/local/bin/helm /usr/local/bin/helm
COPY --from=build /usr/local/bin/kustomize /usr/local/bin/kustomize
COPY --from=build /app/target/api.jar /api.jar
USER 10001
ENTRYPOINT ["java","-jar","/api.jar"]
