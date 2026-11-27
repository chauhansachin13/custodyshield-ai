package com.statestreet.custodyshield.service;

import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;

import java.util.List;
import java.util.Map;

@Service
public class AiEngineClient {

    private final RestClient restClient;

    public AiEngineClient(RestClient aiEngineRestClient) {
        this.restClient = aiEngineRestClient;
    }

    public Map<String, Object> fetchHealth() {
        try {
            return restClient.get()
                    .uri("/health/ready")
                    .retrieve()
                    .body(new ParameterizedTypeReference<>() {});
        } catch (Exception ex) {
            return Map.of("status", "unreachable", "error", ex.getMessage());
        }
    }

    public Map<String, Object> queryCopilot(String question, Long incidentId, String bearerToken) {
        try {
            Map<String, Object> payload = incidentId == null
                    ? Map.of("question", question)
                    : Map.of("question", question, "incident_id", incidentId);

            var req = restClient.post()
                    .uri("/api/v1/copilot/query")
                    .contentType(MediaType.APPLICATION_JSON);

            if (bearerToken != null && !bearerToken.isBlank()) {
                req = req.header("Authorization", bearerToken);
            }
            return req.body(payload)
                    .retrieve()
                    .body(new ParameterizedTypeReference<>() {});
        } catch (Exception ex) {
            // Circuit-breaker degraded fallback so Java gateway stays resilient
            return Map.of(
                    "blocked", false,
                    "degraded_mode", true,
                    "llm_provider", "java_gateway_circuit_breaker",
                    "answer", "AI Engine temporarily unavailable (" + ex.getMessage() + "). Escalate via incident queue and consult NIST-AC-6 / RUNBOOK-EXFIL-01.",
                    "agent_trace", List.of(Map.of("agent", "JavaGatewayFallback", "status", "DEGRADED"))
            );
        }
    }
}
