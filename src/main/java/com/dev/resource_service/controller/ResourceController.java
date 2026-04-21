package com.dev.resource_service.controller;

import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api")
public class ResourceController {

    @GetMapping("/me")
    public Map<String, Object> me(@AuthenticationPrincipal Jwt jwt) {
        return Map.of(
            "email", jwt.getClaim("email"),
            "roles", jwt.getClaim("roles"),
            "subject", jwt.getSubject(),
            "expires_at", jwt.getExpiresAt().toString()
        );
    }

    @GetMapping("/admin/dashboard")
    public Map<String, Object> adminDashboard(@AuthenticationPrincipal Jwt jwt) {
        return Map.of(
            "message", "Welcome to admin dashboard",
            "email", jwt.getClaim("email")
        );
    }
}