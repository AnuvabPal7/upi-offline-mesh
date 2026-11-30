package com.demo.upimesh.config;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

@Component
public class BridgeApiKeyFilter extends OncePerRequestFilter {

    @Value("${bridge.api.key}")
    private String expectedApiKey;

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        if (request.getRequestURI().equals("/api/bridge/ingest")) {
            String providedKey = request.getHeader("X-Bridge-Api-Key");
            if (!isValidKey(providedKey)) {
                response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
                response.setContentType("application/json");
                // Fixed text only, so there is nothing to escape. The status is in the body
                // as well as the HTTP status line, so it is visible in a browser or a screenshot.
                response.getWriter().write(
                        "{\"status\":401,\"error\":\"Unauthorized\",\"message\":\"Invalid or missing API key\"}");
                return;
            }
        }
        filterChain.doFilter(request, response);
    }

    // Constant-time comparison: String.equals stops at the first different character,
    // which can leak how much of a guessed key was correct through response timing.
    private boolean isValidKey(String providedKey) {
        if (providedKey == null) {
            return false;
        }
        return MessageDigest.isEqual(
                providedKey.getBytes(StandardCharsets.UTF_8),
                expectedApiKey.getBytes(StandardCharsets.UTF_8));
    }
}