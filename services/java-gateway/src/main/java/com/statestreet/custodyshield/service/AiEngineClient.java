package com.statestreet.custodyshield.service;

import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Service;
import org.springframework.web.client.HttpStatusCodeException;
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
            return Map.of("status", "unreachable", "error", String.valueOf(ex.getMessage()));
        }
    }

    public ResponseEntity<Object> forwardGet(String path, String bearerToken) {
        try {
            var req = restClient.get().uri(path);
            if (bearerToken != null && !bearerToken.isBlank()) {
                req = req.header("Authorization", bearerToken);
            }
            Object body = req.retrieve().body(Object.class);
            return ResponseEntity.ok(body);
        } catch (HttpStatusCodeException ex) {
            return ResponseEntity.status(ex.getStatusCode()).body(ex.getResponseBodyAs(Object.class));
        } catch (Exception ex) {
            return ResponseEntity.status(503).body(Map.of(
                    "degraded_mode", true,
                    "detail", "AI Engine unavailable (" + ex.getMessage() + ")"
            ));
        }
    }

    public ResponseEntity<Object> forwardPost(String path, Object body, String bearerToken) {
        try {
            var req = restClient.post()
                    .uri(path)
                    .contentType(MediaType.APPLICATION_JSON);
            if (bearerToken != null && !bearerToken.isBlank()) {
                req = req.header("Authorization", bearerToken);
            }
            if (body != null) {
                req = req.body(body);
            }
            Object resp = req.retrieve().body(Object.class);
            return ResponseEntity.ok(resp);
        } catch (HttpStatusCodeException ex) {
            return ResponseEntity.status(ex.getStatusCode()).body(ex.getResponseBodyAs(Object.class));
        } catch (Exception ex) {
            // Circuit-breaker fallback for Copilot/AI engine unavailability
            return ResponseEntity.ok(Map.of(
                    "blocked", false,
                    "degraded_mode", true,
                    "llm_provider", "java_gateway_circuit_breaker",
                    "answer", "AI Engine temporarily unavailable (" + ex.getMessage() + "). Escalate via incident queue and consult NIST-AC-6 / RUNBOOK-EXFIL-01.",
                    "agent_trace", List.of(Map.of("agent", "JavaGatewayFallback", "status", "DEGRADED"))
            ));
        }
    }

    public ResponseEntity<Object> forwardDelete(String path, String bearerToken) {
        try {
            var req = restClient.delete().uri(path);
            if (bearerToken != null && !bearerToken.isBlank()) {
                req = req.header("Authorization", bearerToken);
            }
            Object body = req.retrieve().body(Object.class);
            return ResponseEntity.ok(body);
        } catch (HttpStatusCodeException ex) {
            return ResponseEntity.status(ex.getStatusCode()).body(ex.getResponseBodyAs(Object.class));
        } catch (Exception ex) {
            return ResponseEntity.status(503).body(Map.of("detail", "AI Engine unavailable (" + ex.getMessage() + ")"));
        }
    }

    public Map<String, Object> queryCopilot(String question, Long incidentId, String sessionId, String bearerToken) {
        Map<String, Object> payload = incidentId == null
                ? Map.of("question", question, "session_id", sessionId == null ? "default-soc-session" : sessionId)
                : Map.of("question", question, "incident_id", incidentId, "session_id", sessionId == null ? "default-soc-session" : sessionId);
        Object body = forwardPost("/api/v1/copilot/query", payload, bearerToken).getBody();
        @SuppressWarnings("unchecked")
        Map<String, Object> map = (Map<String, Object>) body;
        return map;
    }
}
