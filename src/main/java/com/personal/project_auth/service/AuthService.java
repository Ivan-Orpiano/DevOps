package com.personal.project_auth.service;

import com.personal.project_auth.entity.User;
import com.personal.project_auth.repository.UserRepository;
import com.personal.project_auth.exception.UserAlreadyExistsException;
import com.personal.project_auth.exception.InvalidOtpException;
import jakarta.mail.MessagingException;
import jakarta.mail.internet.MimeMessage;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.mail.javamail.MimeMessageHelper;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.Map;
import java.util.Random;

@Service
@RequiredArgsConstructor
@Slf4j
public class AuthService {
    private static final Random RANDOM = new Random();

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JavaMailSender mailSender;
    private final JwtService jwtService;

    @Value("${app.mail.from:noreply@project-auth.com}")
    private String fromEmail;

    @Value("${app.otp.expiry-minutes:10}")
    private int otpExpiryMinutes;

    @Transactional
    public String signup(String username, String email, String password) {
        if (userRepository.existsByUsername(username)) {
            throw new UserAlreadyExistsException("Username is already taken!");
        }
        if (userRepository.existsByEmail(email)) {
            throw new UserAlreadyExistsException("Email is already in use!");
        }

        String otp = generateOtp();
        User user = User.builder()
                .username(username)
                .email(email)
                .password(passwordEncoder.encode(password))
                .enabled(false)
                .otp(otp)
                .otpExpiry(LocalDateTime.now().plusMinutes(otpExpiryMinutes))
                .build();

        userRepository.save(user);
        sendOtpEmail(email, otp);

        return "Signup successful! Please check your email for the OTP verification code.";
    }

    @Transactional
    public void verifyOtp(String email, String otp) {
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new InvalidOtpException("User not found!"));

        if (user.isEnabled()) {
            throw new InvalidOtpException("Account is already verified!");
        }

        if (user.getOtp() == null || !user.getOtp().equals(otp)) {
            throw new InvalidOtpException("Invalid OTP!");
        }

        if (user.getOtpExpiry() == null || user.getOtpExpiry().isBefore(LocalDateTime.now())) {
            throw new InvalidOtpException("OTP has expired!");
        }

        user.setEnabled(true);
        user.setOtp(null);
        user.setOtpExpiry(null);
        userRepository.save(user);
    }

    public String login(String email, String password) {
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new BadCredentialsException("Invalid email or password"));

        // Check the password BEFORE revealing whether the account is verified
        if(!passwordEncoder.matches(password, user.getPassword())) {
            throw new BadCredentialsException("Invalid email or password");
        }

        if(!user.isEnabled()) {
            throw new DisabledException("Account not verified! Please verify your OTP");
        }

        return jwtService.generateToken(Map.<String, Object>of("username", user.getUsername()), user.getEmail());
    }

    public User getUserByEmail(String email) {
        return userRepository.findByEmail(email)
                .orElseThrow(() -> new InvalidOtpException("User not found!"));
    }

    public void resendOtp(String email) {
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new InvalidOtpException("User not found!"));

        if (user.isEnabled()) {
            throw new InvalidOtpException("Account is already verified!");
        }

        String otp = generateOtp();
        user.setOtp(otp);
        user.setOtpExpiry(LocalDateTime.now().plusMinutes(otpExpiryMinutes));
        userRepository.save(user);
        sendOtpEmail(email, otp);
    }

    private String generateOtp() {
        return String.format("%06d", RANDOM.nextInt(1_000_000));
    }

    private void sendOtpEmail(String to, String otp) {
        try {
            MimeMessage message = mailSender.createMimeMessage();
            MimeMessageHelper helper = new MimeMessageHelper(message, true);
            helper.setFrom(fromEmail);
            helper.setTo(to);
            helper.setSubject("Your OTP Verification Code");
            helper.setText(String.format("""
                    <html>
                    <body>
                        <h2>Email Verification</h2>
                        <p>Your OTP verification code is: <strong>%s</strong></p>
                        <p>This code will expire in %d minutes.</p>
                        <p>If you didn't request this, please ignore this email.</p>
                    </body>
                    </html>
                    """, otp, otpExpiryMinutes), true);
            mailSender.send(message);
            log.info("OTP email sent to: {}", to);
        } catch (MessagingException e) {
            log.error("Failed to send OTP email to: {}", to, e);
            throw new RuntimeException("Failed to send OTP email", e);
        }
    }
}
