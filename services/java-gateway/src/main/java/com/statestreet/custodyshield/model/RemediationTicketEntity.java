package com.statestreet.custodyshield.model;

import jakarta.persistence.*;
import java.time.OffsetDateTime;

@Entity
@Table(name = "remediation_tickets")
public class RemediationTicketEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    @Column(name = "ticket_id")
    private Long ticketId;

    @Column(name = "incident_id")
    private Long incidentId;

    @Column(name = "cve_id")
    private String cveId;

    @Column(name = "ticket_type", nullable = false)
    private String ticketType;

    @Column(name = "target_service", nullable = false)
    private String targetService;

    @Column(name = "title", nullable = false)
    private String title;

    @Column(name = "status", nullable = false)
    private String status;

    @Column(name = "created_by", nullable = false)
    private String createdBy;

    @Column(name = "approved_by")
    private String approvedBy;

    @Column(name = "created_at", nullable = false)
    private OffsetDateTime createdAt;

    @Column(name = "executed_at")
    private OffsetDateTime executedAt;

    public Long getTicketId() { return ticketId; }
    public Long getIncidentId() { return incidentId; }
    public String getCveId() { return cveId; }
    public String getTicketType() { return ticketType; }
    public String getTargetService() { return targetService; }
    public String getTitle() { return title; }
    public String getStatus() { return status; }
    public String getCreatedBy() { return createdBy; }
    public String getApprovedBy() { return approvedBy; }
    public OffsetDateTime getCreatedAt() { return createdAt; }
    public OffsetDateTime getExecutedAt() { return executedAt; }
}
