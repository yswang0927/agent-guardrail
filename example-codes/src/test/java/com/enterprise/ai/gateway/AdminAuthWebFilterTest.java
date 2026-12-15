package com.enterprise.ai.gateway;

import com.enterprise.ai.gateway.config.AiSecurityProperties;
import com.enterprise.ai.gateway.filter.AdminAuthWebFilter;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;

import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.*;

class AdminAuthWebFilterTest {

    private final ObjectMapper objectMapper = JsonMapper.builder().build();

    @Test
    void shouldRejectAdminEndpointWithoutToken() {
        AiSecurityProperties props = new AiSecurityProperties();
        props.getAdmin().setAuthEnabled(true);
        props.getAdmin().setApiToken("secret-token-123");

        AdminAuthWebFilter filter = new AdminAuthWebFilter(props, objectMapper);
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/admin/audit/logs").build()
        );
        WebFilterChain chain = ex -> Mono.error(new AssertionError("Should not reach downstream"));

        StepVerifier.create(filter.filter(exchange, chain))
                .verifyComplete();

        assertEquals(HttpStatus.UNAUTHORIZED, exchange.getResponse().getStatusCode());
    }

    @Test
    void shouldAllowAdminEndpointWithValidBearerOrHeaderToken() {
        AiSecurityProperties props = new AiSecurityProperties();
        props.getAdmin().setAuthEnabled(true);
        props.getAdmin().setApiToken("secret-token-123");

        AdminAuthWebFilter filter = new AdminAuthWebFilter(props, objectMapper);

        AtomicBoolean passedBearer = new AtomicBoolean(false);
        MockServerWebExchange bearerEx = MockServerWebExchange.from(
                MockServerHttpRequest.get("/admin/audit/logs")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer secret-token-123")
                        .build()
        );
        StepVerifier.create(filter.filter(bearerEx, ex -> {
            passedBearer.set(true);
            return Mono.empty();
        })).verifyComplete();
        assertTrue(passedBearer.get());

        AtomicBoolean passedHeader = new AtomicBoolean(false);
        MockServerWebExchange headerEx = MockServerWebExchange.from(
                MockServerHttpRequest.post("/admin/security/keywords/reload")
                        .header("X-Admin-Token", "secret-token-123")
                        .build()
        );
        StepVerifier.create(filter.filter(headerEx, ex -> {
            passedHeader.set(true);
            return Mono.empty();
        })).verifyComplete();
        assertTrue(passedHeader.get());
    }
}
