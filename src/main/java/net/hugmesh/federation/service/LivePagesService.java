package net.hugmesh.federation.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import net.hugmesh.federation.model.AuthoredPage;
import net.hugmesh.federation.model.AuthoredPageRevision;
import net.hugmesh.federation.model.FederationModule;
import net.hugmesh.federation.model.LivePageSource;
import net.hugmesh.federation.repository.AuthoredPageRepository;
import net.hugmesh.federation.repository.AuthoredPageRevisionRepository;
import net.hugmesh.federation.repository.FederationModuleRepository;
import net.hugmesh.federation.repository.LivePageSourceRepository;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;
import reactor.core.publisher.Flux;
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
    /** The "module" shown for a page the domain admin wrote directly. */
    public static final String AUTHORED = "(this domain)";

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
    private final AuthoredPageRepository authored;
    private final AuthoredPageRevisionRepository revisions;

    public LivePagesService(FederationModuleRepository modules, LivePageSourceRepository sources,
                            AuthoredPageRepository authored, AuthoredPageRevisionRepository revisions) {
        this.modules = modules;
        this.sources = sources;
        this.authored = authored;
        this.revisions = revisions;
    }

    public Mono<LivePages> read(String domain, boolean authenticated, Set<String> roles) {
        boolean staff = roles.contains("ADMIN") || roles.contains("SUPERADMIN");
        // The domain's own authored pages come first and win a clash with a module's page.
        Mono<List<LivePage>> own = authored.findByDomainOrderBySlugAsc(domain)
                .map(a -> new LivePage(a.slug(), a.title(), a.audience(), a.html(), null, AUTHORED))
                .collectList();
        Mono<List<LivePage>> fromModules = modules
                .findAllByEnabledTrueAndCircuitStateAndDomainOrderByKindAscSlugAsc(CLOSED, domain)
                // an internal module's pages are for staff only, whatever the page's own audience says
                .filter(m -> staff || "public".equals(m.getVisibility()))
                .concatMap(m -> Flux.fromIterable(pagesOf(m)))
                .collectList();
        Mono<List<LivePage>> pages = Mono.zip(own, fromModules)
                .map(t -> visibleMerged(t.getT1(), t.getT2(), authenticated, roles));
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

    /** The domain's own pages first, then the modules'; one page per address; only what the visitor may see. */
    static List<LivePage> visibleMerged(List<LivePage> own, List<LivePage> fromModules, boolean authenticated,
                                        Set<String> roles) {
        java.util.Set<String> taken = new java.util.HashSet<>();
        List<LivePage> merged = new ArrayList<>();
        for (List<LivePage> source : List.of(own, fromModules)) {
            for (LivePage p : source) {
                if (taken.add(p.slug())) {
                    merged.add(p);
                }
            }
        }
        return merged.stream().filter(p -> LivePageRules.visibleTo(p.audience(), authenticated, roles))
                .limit(LivePageRules.MAX_PAGES).toList();
    }

    // ── pages a domain admin writes directly (no repository, token, folder or ArgoCD) ──

    /** Everything the admin editor lists: every authored page of the domain, any audience. */
    public Flux<AuthoredPage> authoredPages(String domain) {
        return authored.findByDomainOrderBySlugAsc(domain);
    }

    /** Save (create or replace) one authored page and keep the revision. */
    public Mono<AuthoredPage> save(String domain, String slug, String title, String audience, String html, String by) {
        String aud = audience == null || audience.isBlank() ? LivePageRules.DEFAULT_AUDIENCE : audience;
        String why = LivePageRules.authoredProblem(slug, title == null ? null : title.trim(), aud, html);
        if (why != null) {
            return Mono.error(new ResponseStatusException(HttpStatus.BAD_REQUEST, why));
        }
        return authored.findByDomainAndSlug(domain, slug).hasElement().zipWith(authored.countByDomain(domain))
                .flatMap(t -> t.getT1() || t.getT2() < LivePageRules.MAX_PAGES
                        ? Mono.just(true)
                        : Mono.<Boolean>error(new ResponseStatusException(HttpStatus.CONFLICT,
                                "a domain may write at most " + LivePageRules.MAX_PAGES + " live pages")))
                .then(Mono.defer(() -> authored.upsert(domain, slug, title.trim(), aud, html, by)))
                .then(Mono.defer(() -> revisions.snapshot(domain, slug)))
                .then(Mono.defer(() -> authored.findByDomainAndSlug(domain, slug)));
    }

    public Mono<Void> removeAuthored(String domain, String slug) {
        return authored.remove(domain, slug).then();
    }

    public Flux<AuthoredPageRevision> history(String domain, String slug) {
        return revisions.findByDomainAndSlugOrderByVersionDesc(domain, slug);
    }

    /** Restore an old revision as a NEW revision (the history only ever grows). */
    public Mono<AuthoredPage> rollback(String domain, String slug, int version, String by) {
        return revisions.findByDomainAndSlugAndVersion(domain, slug, version)
                .switchIfEmpty(Mono.error(new ResponseStatusException(HttpStatus.NOT_FOUND, "no such revision")))
                .flatMap(r -> save(domain, slug, r.title(), r.audience(), r.html(), by));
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
