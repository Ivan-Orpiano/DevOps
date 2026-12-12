package com.personal.project_auth.controller;

import com.personal.project_auth.dto.AuthResponse;
import com.personal.project_auth.dto.LoginRequest;
import com.personal.project_auth.dto.SignupRequest;
import com.personal.project_auth.dto.VerifyOtpRequest;
import com.personal.project_auth.exception.InvalidOtpException;
import com.personal.project_auth.exception.UserAlreadyExistsException;
import com.personal.project_auth.service.AuthService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import org.springframework.security.core.AuthenticationException;
import io.jsonwebtoken.JwtException;

@RestController
@RequestMapping("/api/auth")
@RequiredArgsConstructor
@Slf4j
public class AuthController {
    private final AuthService authService;

    @PostMapping("/signup")
    public ResponseEntity<AuthResponse> signup(@Valid @RequestBody SignupRequest request) {
        try {
            String message = authService.signup(request.getUsername(), request.getEmail(), request.getPassword());
            return ResponseEntity.ok(new AuthResponse(message, true));
        } catch (UserAlreadyExistsException e) {
            return ResponseEntity.badRequest().body(new AuthResponse(e.getMessage(), false));
        } catch (Exception e) {
            log.error("Signup failed for {}", request.getEmail(), e);
            return ResponseEntity.internalServerError().body(new AuthResponse("Signup failed. Please try again later.", false));
        }
    }

    @PostMapping("/verify-otp")
    public ResponseEntity<AuthResponse> verifyOtp(@Valid @RequestBody VerifyOtpRequest request) {
        try {
            authService.verifyOtp(request.getEmail(), request.getOtp());
            return ResponseEntity.ok(new AuthResponse("OTP verified successfully! Account is now active.", true));
        } catch (InvalidOtpException e) {
            return ResponseEntity.badRequest().body(new AuthResponse(e.getMessage(), false));
        } catch (JwtException e) {
            // This should not happen since /api/auth/** should bypass JWT filter,
            // but handle it gracefully if it does
            log.warn("JWT exception during OTP verification for {}: {}", request.getEmail(), e.getMessage());
            return ResponseEntity.badRequest().body(new AuthResponse("Invalid or expired token in request. Please remove Authorization header.", false));
        } catch (Exception e) {
            log.error("OTP verification failed for {}", request.getEmail(), e);
            return ResponseEntity.internalServerError().body(new AuthResponse("Verification failed. Please try again later.", false));
        }
    }

    @PostMapping("/login")
    public ResponseEntity<AuthResponse> login(@Valid @RequestBody LoginRequest request) {
        try {
            String token = authService.login(request.getEmail(), request.getPassword());
            // Get user details
            var user = authService.getUserByEmail(request.getEmail());
            return ResponseEntity.ok(new AuthResponse("Login successful!", true, token, user.getUsername(), user.getEmail()));
        } catch (AuthenticationException e) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(new AuthResponse(e.getMessage(), false));
        } catch (InvalidOtpException e) {
            return ResponseEntity.badRequest().body(new AuthResponse(e.getMessage(), false));
        } catch (Exception e) {
            log.error("Login failed for {}", request.getEmail(), e);
            return ResponseEntity.internalServerError().body(new AuthResponse("Login failed. Please try again later.", false));
        }
    }

    @PostMapping("/resend-otp")
    public ResponseEntity<AuthResponse> resendOtp(@RequestParam String email) {
        try {
            authService.resendOtp(email);
            return ResponseEntity.ok(new AuthResponse("OTP resent successfully! Check your email.", true));
        } catch (InvalidOtpException e) {
            return ResponseEntity.badRequest().body(new AuthResponse(e.getMessage(), false));
        } catch (Exception e) {
            log.error("Failed to resend OTP for {}", email, e);
            return ResponseEntity.internalServerError().body(new AuthResponse("Failed to resend OTP. Please try again later.", false));
        }
    }
}
