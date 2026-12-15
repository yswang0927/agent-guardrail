package com.enterprise.ai.gateway.filter;

import com.enterprise.ai.gateway.config.AiSecurityProperties;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;
import tools.jackson.databind.ObjectMapper;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Map;

/**
 * 管理端点鉴权过滤器：保护 /admin/** 接口（如审计日志查询、敏感词库热更新）
 * 支持通过 Authorization: Bearer <token> 或 X-Admin-Token 请求头进行常量时间 Token 校验
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 2)
public class AdminAuthWebFilter implements WebFilter {

    private static final String ADMIN_PATH_PREFIX = "/admin/";
    private static final String HEADER_ADMIN_TOKEN = "X-Admin-Token";
    private static final String BEARER_PREFIX = "Bearer ";

    private final AiSecurityProperties properties;
    private final ObjectMapper objectMapper;

    public AdminAuthWebFilter(AiSecurityProperties properties, ObjectMapper objectMapper) {
        this.properties = properties;
        this.objectMapper = objectMapper;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        String path = exchange.getRequest().getURI().getPath();
        if (!path.startsWith(ADMIN_PATH_PREFIX) || !properties.getAdmin().isAuthEnabled()) {
            return chain.filter(exchange);
        }

        String expectedToken = properties.getAdmin().getApiToken();
        if (expectedToken == null || expectedToken.isBlank()) {
            return unauthorized(exchange, "Admin API token is not configured");
        }

        String providedToken = extractToken(exchange.getRequest());
        if (providedToken == null || !constantTimeEquals(expectedToken, providedToken)) {
            return unauthorized(exchange, "Unauthorized: missing or invalid admin token");
        }

        return chain.filter(exchange);
    }

    private String extractToken(ServerHttpRequest request) {
        String adminHeader = request.getHeaders().getFirst(HEADER_ADMIN_TOKEN);
        if (adminHeader != null && !adminHeader.isBlank()) {
            return adminHeader.trim();
        }
        String authHeader = request.getHeaders().getFirst(HttpHeaders.AUTHORIZATION);
        if (authHeader != null && authHeader.startsWith(BEARER_PREFIX)) {
            return authHeader.substring(BEARER_PREFIX.length()).trim();
        }
        return null;
    }

    private boolean constantTimeEquals(String expected, String actual) {
        return MessageDigest.isEqual(
                expected.getBytes(StandardCharsets.UTF_8),
                actual.getBytes(StandardCharsets.UTF_8)
        );
    }

    private Mono<Void> unauthorized(ServerWebExchange exchange, String message) {
        ServerHttpResponse response = exchange.getResponse();
        response.setStatusCode(HttpStatus.UNAUTHORIZED);
        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
        byte[] bytes = objectMapper.writeValueAsBytes(Map.of(
                "code", HttpStatus.UNAUTHORIZED.value(),
                "message", message
        ));
        DataBuffer buffer = response.bufferFactory().wrap(bytes);
        return response.writeWith(Mono.just(buffer));
    }
}
