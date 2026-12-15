package com.enterprise.ai.gateway.proxy;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/**
 * 纯 WebFlux 响应式大模型代理控制器 (替代 Spring Cloud Gateway 路由)
 * 自动透传经过 RequestSecurityWebFilter 脱敏/封装后的请求体，并根据 stream 字段
 * 自适应返回 SSE 流式响应 (text/event-stream) 或非流式 JSON 响应
 */
@RestController
public class AiProxyController {

    private final WebClient upstreamLlmWebClient;
    private final ObjectMapper objectMapper;

    public AiProxyController(@Qualifier("upstreamLlmWebClient") WebClient upstreamLlmWebClient,
                             ObjectMapper objectMapper) {
        this.upstreamLlmWebClient = upstreamLlmWebClient;
        this.objectMapper = objectMapper;
    }

    @PostMapping(value = {"/v1/chat/completions", "/v1/completions"})
    public Mono<Void> proxyLlmRequest(ServerHttpRequest request,
                                      ServerHttpResponse response,
                                      @RequestBody byte[] requestBodyBytes) {
        String path = request.getURI().getPath();
        boolean isStream = false;
        try {
            JsonNode node = objectMapper.readTree(requestBodyBytes);
            isStream = node.path("stream").asBoolean(false);
        } catch (Exception ignored) {
        }

        String authHeader = request.getHeaders().getFirst(HttpHeaders.AUTHORIZATION);

        WebClient.RequestBodySpec reqSpec = upstreamLlmWebClient.post()
                .uri(path)
                .contentType(MediaType.APPLICATION_JSON);
        if (authHeader != null && !authHeader.isBlank()) {
            reqSpec.header(HttpHeaders.AUTHORIZATION, authHeader);
        }

        if (isStream) {
            response.getHeaders().setContentType(MediaType.TEXT_EVENT_STREAM);
            Flux<DataBuffer> sseFlux = reqSpec
                    .accept(MediaType.TEXT_EVENT_STREAM)
                    .bodyValue(requestBodyBytes)
                    .retrieve()
                    .bodyToFlux(DataBuffer.class);
            return response.writeWith(sseFlux);
        } else {
            response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
            Mono<DataBuffer> jsonMono = reqSpec
                    .accept(MediaType.APPLICATION_JSON)
                    .bodyValue(requestBodyBytes)
                    .retrieve()
                    .bodyToMono(DataBuffer.class);
            return response.writeWith(jsonMono);
        }
    }
}
