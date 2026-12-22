package net.hugmesh.federation.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import net.hugmesh.federation.model.FederationModule;
import net.hugmesh.federation.model.LivePageSource;
import net.hugmesh.federation.repository.FederationModuleRepository;
import net.hugmesh.federation.repository.LivePageSourceRepository;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;
import reactor.core.publisher.Mono;

/**
 * The pages live federated modules contribute to a domain, and the domain's choice of which copy
 * (static or live) shows when both exist (hugmesh-generator#1603).
 *
 * <p>Domain-scoped in the QUERY (the module finder is keyed by domain), filtered by the visitor's
 * standing HERE so a body is never sent to someone the page is not for, and a module whose
 * {@code metadata.pages} is malformed contributes nothing (it cannot be saved that way, but a row
 * edited by hand must not break the list).
 */
@Service
public class LivePagesService {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String CLOSED = "closed";

    /** One live page as the shell receives it. */
    public record LivePage(String slug, String title, String audience, String html, String entry, String module) {
    }

    /** The pages plus, for each address with a stored choice, the copy to show. */
    public record LivePages(List<LivePage> pages, Map<String, String> prefer) {
        public LivePages {
            pages = List.copyOf(pages);
            prefer = Map.copyOf(prefer);
        }

        @Override
        public List<LivePage> pages() {
            return List.copyOf(pages);
        }

        @Override
        public Map<String, String> prefer() {
            return Map.copyOf(prefer);
        }
    }

    private final FederationModuleRepository modules;
    private final LivePageSourceRepository sources;

    public LivePagesService(FederationModuleRepository modules, LivePageSourceRepository sources) {
        this.modules = modules;
        this.sources = sources;
    }

    public Mono<LivePages> read(String domain, boolean authenticated, Set<String> roles) {
        boolean staff = roles.contains("ADMIN") || roles.contains("SUPERADMIN");
        Mono<List<LivePage>> pages = modules
                .findAllByEnabledTrueAndCircuitStateAndDomainOrderByKindAscSlugAsc(CLOSED, domain)
                // an internal module's pages are for staff only, whatever the page's own audience says
                .filter(m -> staff || "public".equals(m.getVisibility()))
                .concatMap(m -> reactor.core.publisher.Flux.fromIterable(pagesOf(m)))
                .filter(p -> LivePageRules.visibleTo(p.audience(), authenticated, roles))
                .take(LivePageRules.MAX_PAGES)
                .collectList();
        Mono<Map<String, String>> prefer = sources.findByDomain(domain)
                .collectMap(LivePageSource::slug, LivePageSource::prefer, LinkedHashMap::new);
        return Mono.zip(pages, prefer).map(t -> new LivePages(t.getT1(), t.getT2()));
    }

    /** A domain ADMIN picks which copy of an address shows. */
    public Mono<Map<String, String>> choose(String domain, String slug, String prefer, String by) {
        if (slug == null || !slug.matches("^[a-z0-9][a-z0-9-]{0,39}$")) {
            return Mono.error(new ResponseStatusException(HttpStatus.BAD_REQUEST, "not a page address"));
        }
        if (prefer == null || !LivePageRules.SOURCES.contains(prefer)) {
            return Mono.error(new ResponseStatusException(HttpStatus.BAD_REQUEST, "prefer must be static or live"));
        }
        return sources.upsert(domain, slug, prefer, by).thenReturn(Map.of("slug", slug, "prefer", prefer));
    }

    /** Back to the default (the static copy). */
    public Mono<Void> reset(String domain, String slug) {
        return sources.clear(domain, slug).then();
    }

    static List<LivePage> pagesOf(FederationModule m) {
        String meta = m.getMetadata();
        if (meta == null || meta.isBlank()) {
            return List.of();
        }
        try {
            JsonNode pages = MAPPER.readTree(meta).get("pages");
            if (pages == null || LivePageRules.problem(pages, m.getSlug()) != null) {
                return List.of();
            }
            List<LivePage> out = new ArrayList<>();
            for (JsonNode p : pages) {
                String aud = p.hasNonNull("audience") ? p.get("audience").asText() : LivePageRules.DEFAULT_AUDIENCE;
                out.add(new LivePage(p.get("slug").asText(), p.get("title").asText().trim(), aud,
                        p.hasNonNull("html") ? p.get("html").asText() : null,
                        p.hasNonNull("entry") ? p.get("entry").asText() : null, m.getSlug()));
            }
            return out;
        } catch (Exception e) {
            return List.of();
        }
    }
}
