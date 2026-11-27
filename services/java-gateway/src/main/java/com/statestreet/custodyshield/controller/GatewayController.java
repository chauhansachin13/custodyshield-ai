package com.statestreet.custodyshield.controller;

import com.statestreet.custodyshield.model.AuditEventEntity;
import com.statestreet.custodyshield.model.IncidentEntity;
import com.statestreet.custodyshield.repository.AuditEventRepository;
import com.statestreet.custodyshield.repository.IncidentRepository;
import com.statestreet.custodyshield.service.AiEngineClient;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/gateway")
public class GatewayController {

    private final IncidentRepository incidentRepository;
    private final AuditEventRepository auditEventRepository;
    private final AiEngineClient aiEngineClient;

    public GatewayController(
            IncidentRepository incidentRepository,
            AuditEventRepository auditEventRepository,
            AiEngineClient aiEngineClient) {
        this.incidentRepository = incidentRepository;
        this.auditEventRepository = auditEventRepository;
        this.aiEngineClient = aiEngineClient;
    }

    @GetMapping("/health")
    public Map<String, Object> health() {
        long openCount = incidentRepository.countByStatusIn(List.of("OPEN", "TRIAGED", "PENDING_APPROVAL"));
        return Map.of(
                "gateway", "UP",
                "database", "CONNECTED",
                "openIncidents", openCount,
                "aiEngine", aiEngineClient.fetchHealth()
        );
    }

    @GetMapping("/dashboard/summary")
    public Map<String, Object> summary() {
        List<String> activeStatuses = List.of("OPEN", "TRIAGED", "PENDING_APPROVAL");
        return Map.of(
                "totalIncidents", incidentRepository.count(),
                "activeIncidents", incidentRepository.countByStatusIn(activeStatuses),
                "criticalActive", incidentRepository.countBySeverityAndStatusIn("CRITICAL", activeStatuses),
                "recentAuditLogs", auditEventRepository.findTop50ByOrderByOccurredAtDesc().size()
        );
    }

    @GetMapping("/incidents")
    public List<IncidentEntity> listIncidents(@RequestParam(required = false) String severity) {
        if (severity != null && !severity.isBlank()) {
            return incidentRepository.findTop50BySeverityOrderByCreatedAtDesc(severity.toUpperCase());
        }
        return incidentRepository.findTop50ByOrderByAnomalyScoreDescCreatedAtDesc();
    }

    @PostMapping("/incidents/{id}/escalate")
    public ResponseEntity<IncidentEntity> escalateIncident(
            @PathVariable Long id,
            @RequestHeader(value = "X-Actor", defaultValue = "soc_analyst") String actor) {
        return incidentRepository.findById(id)
                .map(inc -> {
                    inc.setStatus("PENDING_APPROVAL");
                    inc.setUpdatedAt(OffsetDateTime.now());
                    IncidentEntity saved = incidentRepository.save(inc);

                    AuditEventEntity audit = new AuditEventEntity();
                    audit.setOccurredAt(OffsetDateTime.now());
                    audit.setActor(actor);
                    audit.setActorRole("SOC_ANALYST");
                    audit.setActionType("JAVA_GATEWAY_ESCALATE");
                    audit.setTargetResource("incident:" + id);
                    audit.setOutcome("SUCCESS");
                    auditEventRepository.save(audit);

                    return ResponseEntity.ok(saved);
                })
                .orElseGet(() -> ResponseEntity.notFound().build());
    }

    @GetMapping("/audit-logs")
    public List<AuditEventEntity> listAuditLogs() {
        return auditEventRepository.findTop50ByOrderByOccurredAtDesc();
    }

    @PostMapping("/copilot/ask")
    public Map<String, Object> askCopilot(
            @RequestBody Map<String, Object> body,
            @RequestHeader(value = "Authorization", required = false) String authorization) {
        String question = String.valueOf(body.getOrDefault("question", ""));
        Object incObj = body.get("incident_id");
        Long incidentId = incObj == null ? null : Long.valueOf(String.valueOf(incObj));
        return aiEngineClient.queryCopilot(question, incidentId, authorization);
    }
}
