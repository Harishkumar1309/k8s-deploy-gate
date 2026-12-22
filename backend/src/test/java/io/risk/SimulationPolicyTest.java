package io.risk;

import static org.junit.jupiter.api.Assertions.*;

import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class SimulationPolicyTest {
    private static final Set<String> REGISTRIES = SimulationPolicy.DEFAULT_ALLOWED_REGISTRIES;

    private static String safeDeployment(String extra) {
        return """
            apiVersion: apps/v1
            kind: Deployment
            metadata:
              name: web
            spec:
              replicas: 1
              selector:
                matchLabels:
                  app: web
              template:
                metadata:
                  labels:
                    app: web
                spec:
                  automountServiceAccountToken: false
                  securityContext:
                    runAsNonRoot: true
                    seccompProfile:
                      type: RuntimeDefault
                  containers:
                    - name: app
                      image: nginx:1.27.3
                      securityContext:
                        allowPrivilegeEscalation: false
                        capabilities:
                          drop: ["ALL"]
            %s
            """.formatted(extra);
    }

    @Test
    void allowsSafeWorkloadAndForcesAutomountFalse() {
        var yaml = safeDeployment("").replace("                  automountServiceAccountToken: false\n", "");
        var res = SimulationPolicy.validateAndSanitize(yaml, REGISTRIES);
        assertTrue(res.allowed(), () -> "Unexpected rejections: " + res.rejections());
        assertTrue(res.sanitizedYaml().contains("automountServiceAccountToken: false"));
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: open-all\nspec: {}\n",
        "apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata:\n  name: r\n",
        "apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata:\n  name: rb\n",
        "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: cr\n",
        "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata:\n  name: crb\n",
        "apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: sa\n",
        "apiVersion: example.com/v1\nkind: Widget\nmetadata:\n  name: w\n"
    })
    void rejectsDisallowedResourceKinds(String yaml) {
        var res = SimulationPolicy.validateAndSanitize(yaml, REGISTRIES);
        assertFalse(res.allowed());
    }

    @Test
    void rejectsForbiddenServiceTypesAndExternalIps() {
        var nodePort = "apiVersion: v1\nkind: Service\nmetadata:\n  name: s\nspec:\n  type: NodePort\n";
        assertFalse(SimulationPolicy.validateAndSanitize(nodePort, REGISTRIES).allowed());

        var lb = "apiVersion: v1\nkind: Service\nmetadata:\n  name: s\nspec:\n  type: LoadBalancer\n";
        assertFalse(SimulationPolicy.validateAndSanitize(lb, REGISTRIES).allowed());

        var extIp = "apiVersion: v1\nkind: Service\nmetadata:\n  name: s\nspec:\n  externalIPs:\n    - 203.0.113.10\n";
        assertFalse(SimulationPolicy.validateAndSanitize(extIp, REGISTRIES).allowed());

        var clusterIp = "apiVersion: v1\nkind: Service\nmetadata:\n  name: s\nspec:\n  type: ClusterIP\n  ports:\n    - port: 80\n";
        assertTrue(SimulationPolicy.validateAndSanitize(clusterIp, REGISTRIES).allowed());
    }

    @Test
    void enforcesApprovedRegistriesCapabilitiesAndNoHostAccess() {
        var badReg = safeDeployment("").replace("nginx:1.27.3", "evil.example.com/app:1.0");
        assertFalse(SimulationPolicy.validateAndSanitize(badReg, REGISTRIES).allowed());

        var goodCap = safeDeployment("              add: [\"NET_BIND_SERVICE\"]");
        assertTrue(SimulationPolicy.validateAndSanitize(goodCap, REGISTRIES).allowed());

        var badCap = safeDeployment("              add: [\"NET_ADMIN\"]");
        assertFalse(SimulationPolicy.validateAndSanitize(badCap, REGISTRIES).allowed());

        var priv = safeDeployment("").replace("allowPrivilegeEscalation: false", "privileged: true\n                        allowPrivilegeEscalation: false");
        assertFalse(SimulationPolicy.validateAndSanitize(priv, REGISTRIES).allowed());

        var automountTrue = safeDeployment("").replace("automountServiceAccountToken: false", "automountServiceAccountToken: true");
        assertFalse(SimulationPolicy.validateAndSanitize(automountTrue, REGISTRIES).allowed());

        var hostPath = """
            apiVersion: v1
            kind: Pod
            metadata:
              name: hp
            spec:
              volumes:
                - name: v
                  hostPath:
                    path: /etc
              containers:
                - name: c
                  image: busybox:1.36.1
            """;
        assertFalse(SimulationPolicy.validateAndSanitize(hostPath, REGISTRIES).allowed());
    }

    @Test
    void replacesSecretsAndEnvValuesButRejectsSecretsInConfigMapCommandArgsAnnotations() {
        var secret = """
            apiVersion: v1
            kind: Secret
            metadata:
              name: app-secret
            stringData:
              password: REAL-PASSWORD-12345
            data:
              token: UkVBTC1UT0tFTi05OTk=
            """;
        var sr = SimulationPolicy.validateAndSanitize(secret, REGISTRIES);
        assertTrue(sr.allowed());
        assertFalse(sr.sanitizedYaml().contains("REAL-PASSWORD-12345"));
        assertFalse(sr.sanitizedYaml().contains("UkVBTC1UT0tFTi05OTk="));
        assertTrue(sr.sanitizedYaml().contains("dummy-value"));
        assertTrue(sr.sanitizedYaml().contains("password:"));
        assertTrue(sr.sanitizedYaml().contains("token:"));
        assertFalse(sr.sanitizedYaml().contains("\nspec:"), "Secret must not gain a bogus spec field");

        var cmSecretKey = """
            apiVersion: v1
            kind: ConfigMap
            metadata:
              name: cfg
            data:
              DB_PASSWORD: hidden-value-abc
            """;
        var cmRes = SimulationPolicy.validateAndSanitize(cmSecretKey, REGISTRIES);
        assertFalse(cmRes.allowed());
        assertFalse(cmRes.rejections().toString().contains("hidden-value-abc"));

        var cmAwsKey = """
            apiVersion: v1
            kind: ConfigMap
            metadata:
              name: cfg
            data:
              app.conf: "key=AKIAIOSFODNN7EXAMPLE"
            """;
        assertFalse(SimulationPolicy.validateAndSanitize(cmAwsKey, REGISTRIES).allowed());

        var cmdSecret = safeDeployment("""
                      args:
                        - "--token=secret-value-xyz"
            """);
        var cmdRes = SimulationPolicy.validateAndSanitize(cmdSecret, REGISTRIES);
        assertFalse(cmdRes.allowed());
        assertFalse(cmdRes.rejections().toString().contains("secret-value-xyz"));

        var annSecret = """
            apiVersion: v1
            kind: ConfigMap
            metadata:
              name: cfg
              annotations:
                api_key: super-secret-annotation
            data:
              mode: prod
            """;
        assertFalse(SimulationPolicy.validateAndSanitize(annSecret, REGISTRIES).allowed());
    }

    @Test
    void auditSanitizerRedactsPemJwtAwsGithubAndUriCreds() {
        var raw = "err postgres://admin:s3cr3t@db:5432/app AKIAIOSFODNN7EXAMPLE ghp_12345678901234567890123456 "
            + "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcde12345 "
            + "-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----";
        var clean = AuditService.sanitize(raw);
        assertFalse(clean.contains("s3cr3t"));
        assertFalse(clean.contains("AKIAIOSFODNN7EXAMPLE"));
        assertFalse(clean.contains("ghp_12345678901234567890123456"));
        assertFalse(clean.contains("eyJhbGciOiJIUzI1NiJ9"));
        assertFalse(clean.contains("MIIE..."));
    }
}
