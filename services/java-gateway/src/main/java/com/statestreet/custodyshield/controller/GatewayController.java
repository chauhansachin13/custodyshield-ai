package com.statestreet.custodyshield.controller;

import com.statestreet.custodyshield.model.AuditEventEntity;
import com.statestreet.custodyshield.model.CveEntity;
import com.statestreet.custodyshield.model.IncidentEntity;
import com.statestreet.custodyshield.model.RemediationTicketEntity;
import com.statestreet.custodyshield.model.SqlTraceEntity;
import com.statestreet.custodyshield.repository.AuditEventRepository;
import com.statestreet.custodyshield.repository.CveRepository;
import com.statestreet.custodyshield.repository.IncidentRepository;
import com.statestreet.custodyshield.repository.RemediationTicketRepository;
import com.statestreet.custodyshield.repository.SqlTraceRepository;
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
    private final RemediationTicketRepository ticketRepository;
    private final CveRepository cveRepository;
    private final SqlTraceRepository sqlTraceRepository;
    private final AiEngineClient aiEngineClient;

    public GatewayController(
            IncidentRepository incidentRepository,
            AuditEventRepository auditEventRepository,
            RemediationTicketRepository ticketRepository,
            CveRepository cveRepository,
            SqlTraceRepository sqlTraceRepository,
            AiEngineClient aiEngineClient) {
        this.incidentRepository = incidentRepository;
        this.auditEventRepository = auditEventRepository;
        this.ticketRepository = ticketRepository;
        this.cveRepository = cveRepository;
        this.sqlTraceRepository = sqlTraceRepository;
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
                "pendingTickets", ticketRepository.countByStatus("PENDING_HITL"),
                "openCves", cveRepository.countByStatus("OPEN"),
                "recentAuditLogs", auditEventRepository.findTop50ByOrderByOccurredAtDesc().size()
        );
    }

    @PostMapping("/auth/login")
    public ResponseEntity<Object> login(@RequestBody Map<String, Object> body) {
        return aiEngineClient.forwardPost("/api/v1/auth/login", body, null);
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

    @PostMapping("/incidents/{id}/decision")
    public ResponseEntity<Object> decideIncident(
            @PathVariable Long id,
            @RequestBody Map<String, Object> body,
            @RequestHeader(value = "Authorization", required = false) String auth) {
        return aiEngineClient.forwardPost("/api/v1/incidents/" + id + "/decision", body, auth);
    }

    @GetMapping("/tickets")
    public List<RemediationTicketEntity> listTickets() {
        return ticketRepository.findTop30ByOrderByCreatedAtDesc();
    }

    @PostMapping("/tickets")
    public ResponseEntity<Object> createTicket(
            @RequestBody Map<String, Object> body,
            @RequestHeader(value = "Authorization", required = false) String auth) {
        return aiEngineClient.forwardPost("/api/v1/automation/tickets", body, auth);
    }

    @PostMapping("/tickets/{id}/execute")
    public ResponseEntity<Object> executeTicket(
            @PathVariable Long id,
            @RequestHeader(value = "Authorization", required = false) String auth) {
        return aiEngineClient.forwardPost("/api/v1/automation/tickets/" + id + "/execute", Map.of(), auth);
    }

    @GetMapping("/cves")
    public List<CveEntity> listCves() {
        return cveRepository.findAllByOrderByCvssScoreDesc();
    }

    @GetMapping("/audit-logs")
    public List<AuditEventEntity> listAuditLogs() {
        return auditEventRepository.findTop50ByOrderByOccurredAtDesc();
    }

    @GetMapping("/sql/traces")
    public List<SqlTraceEntity> listSqlTraces() {
        return sqlTraceRepository.findTop20ByOrderByTracedAtDesc();
    }

    @PostMapping("/copilot/ask")
    public Map<String, Object> askCopilot(
            @RequestBody Map<String, Object> body,
            @RequestHeader(value = "Authorization", required = false) String authorization) {
        String question = String.valueOf(body.getOrDefault("question", ""));
        Object incObj = body.get("incident_id");
        Long incidentId = incObj == null ? null : Long.valueOf(String.valueOf(incObj));
        String sessionId = body.get("session_id") == null ? "default-soc-session" : String.valueOf(body.get("session_id"));
        return aiEngineClient.queryCopilot(question, incidentId, sessionId, authorization);
    }

    @GetMapping("/copilot/history")
    public ResponseEntity<Object> copilotHistory(@RequestParam(defaultValue = "default-soc-session") String sessionId) {
        return aiEngineClient.forwardGet("/api/v1/copilot/history?session_id=" + sessionId, null);
    }

    @GetMapping("/rag/evaluate")
    public ResponseEntity<Object> evaluateRag() {
        return aiEngineClient.forwardGet("/api/v1/rag/evaluate", null);
    }

    @GetMapping("/prompts/ab")
    public ResponseEntity<Object> promptAb() {
        return aiEngineClient.forwardGet("/api/v1/prompts/ab", null);
    }

    @GetMapping("/ml/metrics")
    public ResponseEntity<Object> mlMetrics() {
        return aiEngineClient.forwardGet("/api/v1/ml/metrics", null);
    }

    @PostMapping("/ml/predict")
    public ResponseEntity<Object> predictMl(
            @RequestBody Map<String, Object> body,
            @RequestHeader(value = "Authorization", required = false) String auth) {
        return aiEngineClient.forwardPost("/api/v1/ml/predict", body, auth);
    }

    @PostMapping("/ml/drift/check")
    public ResponseEntity<Object> driftCheck(@RequestHeader(value = "Authorization", required = false) String auth) {
        return aiEngineClient.forwardPost("/api/v1/ml/drift/check", Map.of(), auth);
    }

    @PostMapping("/ml/retrain")
    public ResponseEntity<Object> retrainMl(@RequestHeader(value = "Authorization", required = false) String auth) {
        return aiEngineClient.forwardPost("/api/v1/ml/retrain", Map.of(), auth);
    }

    @PostMapping("/monitoring/ingest-batch")
    public ResponseEntity<Object> ingestBatch(
            @RequestBody Map<String, Object> body,
            @RequestHeader(value = "Authorization", required = false) String auth) {
        return aiEngineClient.forwardPost("/api/v1/monitoring/ingest-batch", body, auth);
    }

    @PostMapping("/ops/chaos")
    public ResponseEntity<Object> toggleChaos(
            @RequestBody Map<String, Object> body,
            @RequestHeader(value = "Authorization", required = false) String auth) {
        return aiEngineClient.forwardPost("/api/v1/ops/chaos", body, auth);
    }

    @PostMapping("/sql/execute")
    public ResponseEntity<Object> executeSql(
            @RequestBody Map<String, Object> body,
            @RequestHeader(value = "Authorization", required = false) String auth) {
        return aiEngineClient.forwardPost("/api/v1/sql/execute", body, auth);
    }

    @PostMapping("/sql/advise")
    public ResponseEntity<Object> adviseSql(
            @RequestBody Map<String, Object> body,
            @RequestHeader(value = "Authorization", required = false) String auth) {
        return aiEngineClient.forwardPost("/api/v1/sql/advise", body, auth);
    }

    @GetMapping("/sql/db-stats")
    public ResponseEntity<Object> dbStats() {
        return aiEngineClient.forwardGet("/api/v1/sql/db-stats", null);
    }

    @GetMapping("/sql/benchmarks")
    public ResponseEntity<Object> sqlBenchmarks() {
        return aiEngineClient.forwardGet("/api/v1/sql/benchmarks", null);
    }

    @PostMapping("/security/scan")
    public ResponseEntity<Object> securityScan(
            @RequestBody Map<String, Object> body,
            @RequestHeader(value = "Authorization", required = false) String auth) {
        return aiEngineClient.forwardPost("/api/v1/security/scan", body, auth);
    }

    @GetMapping("/security/iam-posture")
    public ResponseEntity<Object> iamPosture() {
        return aiEngineClient.forwardGet("/api/v1/security/iam-posture", null);
    }

    @GetMapping("/governance/compliance-scorecard")
    public ResponseEntity<Object> complianceScorecard() {
        return aiEngineClient.forwardGet("/api/v1/governance/compliance-scorecard", null);
    }

    @GetMapping("/analytics/service-risk")
    public ResponseEntity<Object> serviceRiskAnalytics() {
        return aiEngineClient.forwardGet("/api/v1/analytics/service-risk", null);
    }

    @GetMapping("/ml/registry")
    public ResponseEntity<Object> mlRegistry() {
        return aiEngineClient.forwardGet("/api/v1/ml/registry", null);
    }

    @PostMapping("/governance/redact-preview")
    public ResponseEntity<Object> redactPreview(@RequestBody Map<String, Object> body) {
        return aiEngineClient.forwardPost("/api/v1/governance/redact-preview", body, null);
    }

    @GetMapping("/security/scan-repo-iac")
    public ResponseEntity<Object> scanRepoIac() {
        return aiEngineClient.forwardGet("/api/v1/security/scan-repo-iac", null);
    }

    @GetMapping("/security/scan-repo-sbom")
    public ResponseEntity<Object> scanRepoSbom() {
        return aiEngineClient.forwardGet("/api/v1/security/scan-repo-sbom", null);
    }

    @PostMapping("/ml/classify-text")
    public ResponseEntity<Object> classifyText(
            @RequestBody Map<String, Object> body,
            @RequestHeader(value = "Authorization", required = false) String auth) {
        return aiEngineClient.forwardPost("/api/v1/ml/classify-text", body, auth);
    }

    @PostMapping("/ml/drift/simulate")
    public ResponseEntity<Object> simulateDrift(@RequestHeader(value = "Authorization", required = false) String auth) {
        return aiEngineClient.forwardPost("/api/v1/ml/drift/simulate", Map.of(), auth);
    }

    @PostMapping("/incidents/{id}/reopen")
    public ResponseEntity<Object> reopenIncident(
            @PathVariable Long id,
            @RequestHeader(value = "Authorization", required = false) String auth) {
        return aiEngineClient.forwardPost("/api/v1/incidents/" + id + "/reopen", Map.of(), auth);
    }

    @DeleteMapping("/copilot/history")
    public ResponseEntity<Object> clearCopilotHistory(
            @RequestParam(defaultValue = "default-soc-session") String sessionId,
            @RequestHeader(value = "Authorization", required = false) String auth) {
        return aiEngineClient.forwardDelete("/api/v1/copilot/history?session_id=" + sessionId, auth);
    }
}
