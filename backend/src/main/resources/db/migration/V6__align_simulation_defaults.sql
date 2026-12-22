-- Align simulation.k8s_version default with analysis.k8s_version and K8sApiLifecycle.DEFAULT_VERSION ('1.32').
-- Note: V4__simulations.sql is intentionally left unmodified to preserve Flyway checksums on
-- existing databases. Non-Compose production deployments should pre-create the risk_worker role
-- with a secret password (or rotate it immediately after initial migration).
alter table simulation alter column k8s_version set default '1.32';
