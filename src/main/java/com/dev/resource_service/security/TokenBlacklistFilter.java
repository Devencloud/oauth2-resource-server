package com.dev.resource_service.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.core.Authentication;

import java.io.IOException;

@Slf4j
@Component
@RequiredArgsConstructor
public class TokenBlacklistFilter extends OncePerRequestFilter {

    private static final String BLACKLIST_PREFIX = "blacklisted_jti:";

    private final RedisTemplate<String, String> redisTemplate;

    @Override
    protected void doFilterInternal(HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain)
            throws ServletException, IOException {

        Authentication authentication = SecurityContextHolder
                .getContext()
                .getAuthentication();

        if (authentication != null && authentication.getPrincipal() instanceof Jwt jwt) {
            
            String username = jwt.getSubject();

            String userKey = "revoked_user:" + username;

            if (Boolean.TRUE.equals(redisTemplate.hasKey(userKey))) {
                log.warn("User '{}' is revoked", username);

                response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
                response.setContentType("application/json");
                response.getWriter().write("{\"error\":\"user_revoked\"}");
                return;
            }

            String jti = jwt.getId();
            log.info("TOKEN JTI = {}", jti);

            if (jti != null && Boolean.TRUE.equals(
                    redisTemplate.hasKey(BLACKLIST_PREFIX + jti))) {

                log.warn("Rejected blacklisted token jti={}", jti);

                response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
                response.setContentType("application/json");
                response.getWriter().write("{\"error\":\"token_revoked\"}");
                return;
            }
        }

        filterChain.doFilter(request, response);
    }
}