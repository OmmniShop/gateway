package com.omnishop.msgateway.config;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.http.HttpCookie;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.nio.charset.StandardCharsets;
import java.security.PublicKey;

@Component
public class JwtAuthFilter implements GlobalFilter {

    private final PublicKey publicKey;

    public JwtAuthFilter() throws Exception {
        this.publicKey = KeyUtils.loadPublicKey("/public_key.pem");
    }

    @Override
    public reactor.core.publisher.Mono<Void> filter(ServerWebExchange exchange,
                                                    org.springframework.cloud.gateway.filter.GatewayFilterChain chain) {

        String path = exchange.getRequest().getURI().getPath();

        if (isPublicEndpoint(path)) {
            return chain.filter(exchange);
        }

        String token = getTokenFromCookies(exchange);

        if (token == null) {
            token = getTokenFromHeader(exchange);
        }

        if (token == null) {
            return unauthorized(exchange, "El token es obligatorio.");
        }

        try {
            Claims claims = Jwts.parser()
                    .verifyWith(this.publicKey)
                    .build()
                    .parseSignedClaims(token)
                    .getPayload();
            exchange = exchange.mutate()
                    .request(exchange.getRequest().mutate()
                            .header("X-User-Id", claims.get("userId", String.class))
                            .header("X-Role", claims.get("rol", String.class))
                            .build())
                    .build();

        } catch (Exception e) {
            return unauthorized(exchange, "Token inválido o expirado");
        }

        return chain.filter(exchange);
    }

    private boolean isPublicEndpoint(String path) {
        return path.contains("/login")
                || path.contains("/register")
                || path.contains("/refresh");
    }

    private String getTokenFromCookies(ServerWebExchange exchange) {
        HttpCookie cookie = exchange.getRequest().getCookies().getFirst("accessToken");
        return cookie != null ? cookie.getValue() : null;
    }

    private Mono<Void> unauthorized(ServerWebExchange exchange, String message) {
        exchange.getResponse().setStatusCode(HttpStatus.UNAUTHORIZED);
        exchange.getResponse().getHeaders().setContentType(MediaType.APPLICATION_JSON);

        String body = "{\"error\": \"" + message.replace("\n","").replace("\r","") + "\"}";
        DataBuffer buffer = exchange.getResponse()
                .bufferFactory()
                .wrap(body.getBytes(StandardCharsets.UTF_8));

        return exchange.getResponse().writeWith(Mono.just(buffer));
    }

    private String getTokenFromHeader(ServerWebExchange exchange) {
        String authHeader = exchange.getRequest().getHeaders().getFirst("Authorization");
        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            return authHeader.substring(7);
        }
        return null;
    }
}
