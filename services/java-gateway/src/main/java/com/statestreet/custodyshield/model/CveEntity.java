package com.statestreet.custodyshield.model;

import jakarta.persistence.*;
import java.time.OffsetDateTime;

@Entity
@Table(name = "cve_vulnerabilities")
public class CveEntity {

    @Id
    @Column(name = "cve_id")
    private String cveId;

    @Column(name = "service_name", nullable = false)
    private String serviceName;

    @Column(name = "package_name", nullable = false)
    private String packageName;

    @Column(name = "installed_version", nullable = false)
    private String installedVersion;

    @Column(name = "fixed_version")
    private String fixedVersion;

    @Column(name = "cvss_score", nullable = false)
    private Float cvssScore;

    @Column(name = "severity", nullable = false)
    private String severity;

    @Column(name = "exploit_available", nullable = false)
    private Boolean exploitAvailable;

    @Column(name = "status", nullable = false)
    private String status;

    @Column(name = "detected_at", nullable = false)
    private OffsetDateTime detectedAt;

    public String getCveId() { return cveId; }
    public String getServiceName() { return serviceName; }
    public String getPackageName() { return packageName; }
    public String getInstalledVersion() { return installedVersion; }
    public String getFixedVersion() { return fixedVersion; }
    public Float getCvssScore() { return cvssScore; }
    public String getSeverity() { return severity; }
    public Boolean getExploitAvailable() { return exploitAvailable; }
    public String getStatus() { return status; }
    public OffsetDateTime getDetectedAt() { return detectedAt; }
}
