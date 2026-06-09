package org.example.security.jwt_form;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class SecurityController {
    @GetMapping("/public")
    public String publicEndpoint() {
        return "Публичный метод. Доступен всем.";
    }

    @GetMapping("/me")
    public String me(Authentication authentication) {
        return "Вы вошли как " + authentication.getName() + " с ролями " + authentication.getAuthorities();
    }

    @GetMapping("/user")
    @PreAuthorize("hasRole('USER')")
    public String userEndpoint() {
        return "Вы вошли как USER.";
    }

    @GetMapping("/admin")
    @PreAuthorize("hasRole('ADMIN')")
    public String adminEndpoint() {
        return "Вы вошли как ADMIN.";
    }

    @GetMapping("/user-or-admin")
    @PreAuthorize("hasAnyRole('USER', 'ADMIN')")
    public String userOrAdminEndpoint() {
        return "Доступно для USER или ADMIN.";
    }
}
