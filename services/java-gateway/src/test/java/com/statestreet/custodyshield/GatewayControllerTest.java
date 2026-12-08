package com.statestreet.custodyshield;

import com.statestreet.custodyshield.controller.GatewayController;
import com.statestreet.custodyshield.model.IncidentEntity;
import com.statestreet.custodyshield.repository.AuditEventRepository;
import com.statestreet.custodyshield.repository.CveRepository;
import com.statestreet.custodyshield.repository.IncidentRepository;
import com.statestreet.custodyshield.repository.RemediationTicketRepository;
import com.statestreet.custodyshield.repository.SqlTraceRepository;
import com.statestreet.custodyshield.service.AiEngineClient;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.http.ResponseEntity;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@WebMvcTest(GatewayController.class)
class GatewayControllerTest {

    @Autowired
    private MockMvc mockMvc;

    @MockitoBean private IncidentRepository incidentRepository;
    @MockitoBean private AuditEventRepository auditEventRepository;
    @MockitoBean private RemediationTicketRepository ticketRepository;
    @MockitoBean private CveRepository cveRepository;
    @MockitoBean private SqlTraceRepository sqlTraceRepository;
    @MockitoBean private AiEngineClient aiEngineClient;

    @Test
    void shouldReturnGatewayHealthAndSummary() throws Exception {
        when(incidentRepository.countByStatusIn(any())).thenReturn(5L);
        when(ticketRepository.countByStatus("PENDING_HITL")).thenReturn(2L);
        when(cveRepository.countByStatus("OPEN")).thenReturn(3L);
        when(aiEngineClient.fetchHealth()).thenReturn(Map.of("status", "ready"));

        mockMvc.perform(get("/api/gateway/health"))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                .andExpect(jsonPath("$.gateway").value("UP"))
                .andExpect(jsonPath("$.openIncidents").value(5));

        mockMvc.perform(get("/api/gateway/dashboard/summary"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.pendingTickets").value(2))
                .andExpect(jsonPath("$.openCves").value(3));
    }

    @Test
    void shouldEscalateIncidentAndWriteAuditLog() throws Exception {
        IncidentEntity inc = new IncidentEntity();
        inc.setIncidentId(101L);
        inc.setServiceName("iam-sts");
        inc.setTitle("Privilege Escalation");
        inc.setSeverity("CRITICAL");
        inc.setStatus("OPEN");
        inc.setAnomalyScore(0.95f);
        inc.setPredictedClass("PRIVILEGE_ESCALATION");
        inc.setModelVersion("v1.0.0");
        inc.setCreatedAt(OffsetDateTime.now());
        inc.setUpdatedAt(OffsetDateTime.now());

        when(incidentRepository.findById(101L)).thenReturn(Optional.of(inc));
        when(incidentRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        when(auditEventRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));

        mockMvc.perform(post("/api/gateway/incidents/101/escalate").header("X-Actor", "soc_analyst"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("PENDING_APPROVAL"));
    }

    @Test
    void shouldListIncidentsFilteredBySeverityAndForwardSqlAdvisor() throws Exception {
        IncidentEntity inc = new IncidentEntity();
        inc.setIncidentId(1L);
        inc.setSeverity("CRITICAL");
        inc.setTitle("Exfiltration");
        when(incidentRepository.findTop50BySeverityOrderByCreatedAtDesc("CRITICAL")).thenReturn(List.of(inc));
        when(aiEngineClient.forwardPost(eq("/api/v1/sql/advise"), any(), any()))
                .thenReturn(ResponseEntity.ok(Map.of("recommendation", "Optimal plan")));

        mockMvc.perform(get("/api/gateway/incidents?severity=critical"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].severity").value("CRITICAL"));

        mockMvc.perform(post("/api/gateway/sql/advise")
                        .contentType("application/json")
                        .content("{\"sql\":\"SELECT * FROM security_incidents\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.recommendation").value("Optimal plan"));
    }
}
