package net.hugmesh.federation.controller;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import net.hugmesh.commons.security.DomainRegistry;
import net.hugmesh.commons.security.PrincipalDomain;
import net.hugmesh.federation.service.LivePagesService;
import net.hugmesh.federation.service.LivePagesService.LivePages;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;

/**
 * Pages added at runtime by live federated modules (hugmesh-generator#1603), with no repository and
 * no ArgoCD. The read is PUBLIC like {@code /capabilities}: an anonymous caller resolves to the
 * "default" domain, a signed-in one to their own validated domain; the body of a page is sent only to
 * a visitor its audience admits.
 */
@Tag(name = "Live pages", description = "Pages contributed by live federated modules, and which copy a domain shows.")
@RestController
@RequestMapping("/api/federation/pages")
public class LivePagesController {

    private final LivePagesService pages;
    private final DomainRegistry domains;

    public LivePagesController(LivePagesService pages, DomainRegistry domains) {
        this.pages = pages;
        this.domains = domains;
    }

    /** Body of a source choice. */
    public record SourceRequest(String prefer) {
    }

    @Operation(summary = "The live pages this visitor may see, and the domain's static-or-live choices",
            operationId = "livePagesList")
    @GetMapping
    public Mono<LivePages> list(@AuthenticationPrincipal Jwt jwt, Authentication auth) {
        return pages.read(domainOf(jwt), jwt != null, rolesOf(auth));
    }

    @Operation(summary = "Choose which copy of a page this domain shows (static or live)",
            operationId = "livePagesChooseSource")
    @PutMapping("/source/{slug}")
    public Mono<Map<String, String>> choose(@AuthenticationPrincipal Jwt jwt, @PathVariable String slug,
                                            @RequestBody SourceRequest body) {
        return pages.choose(domainOf(jwt), slug, body == null ? null : body.prefer(),
                jwt == null ? null : jwt.getSubject());
    }

    @Operation(summary = "Back to the default copy (static) for this page", operationId = "livePagesResetSource")
    @DeleteMapping("/source/{slug}")
    public Mono<Void> reset(@AuthenticationPrincipal Jwt jwt, @PathVariable String slug) {
        return pages.reset(domainOf(jwt), slug);
    }

    private String domainOf(Jwt jwt) {
        // Anonymous -> "default" (commons fails closed to NO_DOMAIN for a null JWT; see CapabilityController).
        PrincipalDomain scope = jwt == null
                ? PrincipalDomain.forDomain(DomainRegistry.DEFAULT_DOMAIN)
                : PrincipalDomain.resolve(jwt, domains);
        return scope.domain();
    }

    private static Set<String> rolesOf(Authentication auth) {
        if (auth == null) {
            return Set.of();
        }
        return auth.getAuthorities().stream().map(a -> a.getAuthority())
                .map(r -> r.startsWith("ROLE_") ? r.substring(5) : r).collect(Collectors.toSet());
    }
}
