package dev.tenanthub.auth.members;

import dev.tenanthub.auth.members.MembershipService.Member;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/** Membros do tenant do token. Só usuários: token de integração (sub não é UUID) recebe 403. */
@RestController
@RequestMapping("/api/members")
class MembersController {

  record NewMember(@NotBlank @Email @Size(max = 320) String email, @NotNull TenantRole role) {}

  record RoleChange(@NotNull TenantRole role) {}

  private final MembershipService members;

  MembersController(MembershipService members) {
    this.members = members;
  }

  @GetMapping
  List<Member> list(@AuthenticationPrincipal Jwt jwt) {
    return members.list(actor(jwt), tenant(jwt));
  }

  @PostMapping
  @ResponseStatus(HttpStatus.CREATED)
  Member add(@AuthenticationPrincipal Jwt jwt, @Valid @RequestBody NewMember in) {
    return members.add(actor(jwt), tenant(jwt), in.email(), in.role());
  }

  @PutMapping("/{userId}")
  @ResponseStatus(HttpStatus.NO_CONTENT)
  void changeRole(
      @AuthenticationPrincipal Jwt jwt,
      @PathVariable UUID userId,
      @Valid @RequestBody RoleChange in) {
    members.changeRole(actor(jwt), tenant(jwt), userId, in.role());
  }

  @DeleteMapping("/{userId}")
  @ResponseStatus(HttpStatus.NO_CONTENT)
  void remove(@AuthenticationPrincipal Jwt jwt, @PathVariable UUID userId) {
    members.remove(actor(jwt), tenant(jwt), userId);
  }

  private static UUID actor(Jwt jwt) {
    try {
      return UUID.fromString(jwt.getSubject());
    } catch (IllegalArgumentException e) {
      throw new ResponseStatusException(HttpStatus.FORBIDDEN, "only users manage members");
    }
  }

  private static UUID tenant(Jwt jwt) {
    return UUID.fromString(
        jwt.getClaimAsString("tid")); // formato garantido pelo validador do decoder
  }
}
