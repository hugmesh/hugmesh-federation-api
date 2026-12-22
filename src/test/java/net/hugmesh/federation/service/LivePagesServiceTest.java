package net.hugmesh.federation.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.Set;
import net.hugmesh.federation.model.AuthoredPage;
import net.hugmesh.federation.model.AuthoredPageRevision;
import net.hugmesh.federation.model.FederationModule;
import net.hugmesh.federation.model.LivePageSource;
import net.hugmesh.federation.repository.AuthoredPageRepository;
import net.hugmesh.federation.repository.AuthoredPageRevisionRepository;
import net.hugmesh.federation.repository.FederationModuleRepository;
import net.hugmesh.federation.repository.LivePageSourceRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.web.server.ResponseStatusException;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

class LivePagesServiceTest {

    FederationModuleRepository modules;
    LivePageSourceRepository sources;
    AuthoredPageRepository authored;
    AuthoredPageRevisionRepository revisions;
    LivePagesService service;

    @BeforeEach
    void setUp() {
        modules = mock(FederationModuleRepository.class);
        sources = mock(LivePageSourceRepository.class);
        authored = mock(AuthoredPageRepository.class);
        revisions = mock(AuthoredPageRevisionRepository.class);
        service = new LivePagesService(modules, sources, authored, revisions);
        when(authored.findByDomainOrderBySlugAsc(anyString())).thenReturn(Flux.empty());
        when(sources.findByDomain(anyString())).thenReturn(Flux.empty());
    }

    private static FederationModule module(String slug, String visibility, String metadata) {
        FederationModule m = new FederationModule();
        m.setSlug(slug);
        m.setVisibility(visibility);
        m.setMetadata(metadata);
        m.setEnabled(true);
        m.setCircuitState("closed");
        return m;
    }

    private void given(FederationModule... ms) {
        when(modules.findAllByEnabledTrueAndCircuitStateAndDomainOrderByKindAscSlugAsc("closed", "brandx"))
                .thenReturn(Flux.just(ms));
    }

    private static final String PAGES = "{\"pages\":["
            + "{\"slug\":\"wiki\",\"title\":\"Wiki\",\"html\":\"<p>open</p>\"},"
            + "{\"slug\":\"wiki-members\",\"title\":\"Members\",\"audience\":\"members\",\"html\":\"<p>secret</p>\"}]}";

    @Test
    void an_anonymous_visitor_gets_only_the_public_pages_never_a_members_body() {
        given(module("wiki", "public", PAGES));
        StepVerifier.create(service.read("brandx", false, Set.of()))
                .assertNext(r -> assertThat(r.pages()).extracting(LivePagesService.LivePage::slug).containsExactly("wiki"))
                .verifyComplete();
    }

    @Test
    void a_signed_in_member_also_gets_the_members_page() {
        given(module("wiki", "public", PAGES));
        StepVerifier.create(service.read("brandx", true, Set.of("USER")))
                .assertNext(r -> assertThat(r.pages()).extracting(LivePagesService.LivePage::slug)
                        .containsExactly("wiki", "wiki-members"))
                .verifyComplete();
    }

    @Test
    void an_internal_module_contributes_only_to_staff() {
        given(module("wiki", "internal", PAGES));
        StepVerifier.create(service.read("brandx", true, Set.of("USER")))
                .assertNext(r -> assertThat(r.pages()).isEmpty()).verifyComplete();
        StepVerifier.create(service.read("brandx", true, Set.of("ADMIN")))
                .assertNext(r -> assertThat(r.pages()).hasSize(2)).verifyComplete();
    }

    @Test
    void the_query_is_keyed_by_the_callers_domain_and_never_the_unscoped_finder() {
        given(module("wiki", "public", PAGES));
        StepVerifier.create(service.read("brandx", false, Set.of())).expectNextCount(1).verifyComplete();
        verify(modules).findAllByEnabledTrueAndCircuitStateAndDomainOrderByKindAscSlugAsc("closed", "brandx");
        verify(modules, never()).findAllByEnabledTrueOrderByKindAscSlugAsc();
    }

    @Test
    void a_module_with_malformed_pages_contributes_nothing_instead_of_breaking_the_list() {
        given(module("wiki", "public", "{\"pages\":[{\"slug\":\"about\",\"title\":\"Hijack\",\"html\":\"x\"}]}"),
                module("good", "public", "{\"pages\":[{\"slug\":\"good\",\"title\":\"Good\",\"html\":\"ok\"}]}"),
                module("junk", "public", "not json"));
        StepVerifier.create(service.read("brandx", false, Set.of()))
                .assertNext(r -> assertThat(r.pages()).extracting(LivePagesService.LivePage::slug).containsExactly("good"))
                .verifyComplete();
    }

    @Test
    void the_stored_choices_travel_with_the_pages() {
        given(module("wiki", "public", PAGES));
        when(sources.findByDomain("brandx")).thenReturn(Flux.just(
                new LivePageSource(1L, "brandx", "wiki", "live", "u", null)));
        StepVerifier.create(service.read("brandx", false, Set.of()))
                .assertNext(r -> assertThat(r.prefer()).containsEntry("wiki", "live")).verifyComplete();
    }

    @Test
    void choosing_a_copy_validates_the_address_and_the_value_and_writes_only_the_callers_domain() {
        when(sources.upsert("brandx", "about", "live", "sub")).thenReturn(Mono.just(1L));
        StepVerifier.create(service.choose("brandx", "about", "live", "sub"))
                .assertNext(m -> assertThat(m).containsEntry("prefer", "live")).verifyComplete();
        StepVerifier.create(service.choose("brandx", "About!", "live", "sub")).expectError(ResponseStatusException.class).verify();
        StepVerifier.create(service.choose("brandx", "about", "both", "sub")).expectError(ResponseStatusException.class).verify();
        verify(sources, never()).upsert("brandx", "About!", "live", "sub");
    }

    // ── pages a domain admin writes directly ──

    private static AuthoredPage page(String slug, String audience, int version) {
        return new AuthoredPage(1L, "brandx", slug, "T " + slug, audience, "<p>" + slug + "</p>", version, "u", null);
    }

    @Test
    void an_authored_page_is_served_with_no_module_at_all_and_obeys_its_audience() {
        given();
        when(authored.findByDomainOrderBySlugAsc("brandx")).thenReturn(
                Flux.just(page("about", "public", 1), page("staff", "admin", 1)));
        StepVerifier.create(service.read("brandx", false, Set.of()))
                .assertNext(r -> assertThat(r.pages()).extracting(LivePagesService.LivePage::slug).containsExactly("about"))
                .verifyComplete();
        StepVerifier.create(service.read("brandx", true, Set.of("ADMIN")))
                .assertNext(r -> assertThat(r.pages()).hasSize(2)).verifyComplete();
    }

    @Test
    void an_authored_page_beats_a_module_page_on_the_same_address() {
        given(module("wiki", "public", "{\"pages\":[{\"slug\":\"wiki\",\"title\":\"Module\",\"html\":\"m\"}]}"));
        when(authored.findByDomainOrderBySlugAsc("brandx")).thenReturn(Flux.just(page("wiki", "public", 3)));
        StepVerifier.create(service.read("brandx", false, Set.of()))
                .assertNext(r -> {
                    assertThat(r.pages()).hasSize(1);
                    assertThat(r.pages().get(0).module()).isEqualTo(LivePagesService.AUTHORED);
                }).verifyComplete();
    }

    @Test
    void saving_validates_with_the_static_editors_limits_before_touching_the_database() {
        StepVerifier.create(service.save("brandx", "Bad Slug", "T", "public", "<p>x</p>", "u"))
                .expectError(ResponseStatusException.class).verify();
        StepVerifier.create(service.save("brandx", "ok", "x".repeat(LivePageRules.TITLE_MAX + 1), "public", "a", "u"))
                .expectError(ResponseStatusException.class).verify();
        StepVerifier.create(service.save("brandx", "ok", "T", "everyone", "a", "u"))
                .expectError(ResponseStatusException.class).verify();
        StepVerifier.create(service.save("brandx", "ok", "T", "public", "x".repeat(LivePageRules.HTML_MAX + 1), "u"))
                .expectError(ResponseStatusException.class).verify();
        verify(authored, never()).upsert(anyString(), anyString(), anyString(), anyString(), anyString(), anyString());
    }

    @Test
    void a_domain_cannot_write_a_thirteenth_page_but_may_replace_an_existing_one() {
        when(authored.findByDomainAndSlug("brandx", "new")).thenReturn(Mono.empty());
        when(authored.countByDomain("brandx")).thenReturn(Mono.just((long) LivePageRules.MAX_PAGES));
        StepVerifier.create(service.save("brandx", "new", "T", "public", "<p>x</p>", "u"))
                .expectError(ResponseStatusException.class).verify();
        verify(authored, never()).upsert(anyString(), anyString(), anyString(), anyString(), anyString(), anyString());

        when(authored.findByDomainAndSlug("brandx", "old")).thenReturn(Mono.just(page("old", "public", 2)));
        when(authored.upsert("brandx", "old", "T", "public", "<p>y</p>", "u")).thenReturn(Mono.just(1L));
        when(revisions.snapshot("brandx", "old")).thenReturn(Mono.just(1L));
        StepVerifier.create(service.save("brandx", "old", "T", "public", "<p>y</p>", "u"))
                .assertNext(p -> assertThat(p.slug()).isEqualTo("old")).verifyComplete();
        verify(revisions).snapshot("brandx", "old");
    }

    @Test
    void rollback_restores_an_old_revision_as_a_new_one_and_404s_a_missing_one() {
        when(revisions.findByDomainAndSlugAndVersion("brandx", "about", 1)).thenReturn(Mono.just(
                new AuthoredPageRevision(9L, "brandx", "about", 1, "Old", "public", "<p>old</p>", "u", null)));
        when(authored.findByDomainAndSlug("brandx", "about")).thenReturn(Mono.just(page("about", "public", 4)));
        when(authored.countByDomain("brandx")).thenReturn(Mono.just(1L));
        when(authored.upsert("brandx", "about", "Old", "public", "<p>old</p>", "me")).thenReturn(Mono.just(1L));
        when(revisions.snapshot("brandx", "about")).thenReturn(Mono.just(1L));
        StepVerifier.create(service.rollback("brandx", "about", 1, "me")).expectNextCount(1).verifyComplete();
        verify(authored).upsert("brandx", "about", "Old", "public", "<p>old</p>", "me");

        when(revisions.findByDomainAndSlugAndVersion("brandx", "about", 99)).thenReturn(Mono.empty());
        StepVerifier.create(service.rollback("brandx", "about", 99, "me"))
                .expectError(ResponseStatusException.class).verify();
    }
}
