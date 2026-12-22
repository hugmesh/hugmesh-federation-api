package net.hugmesh.federation.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.Set;
import net.hugmesh.federation.model.FederationModule;
import net.hugmesh.federation.model.LivePageSource;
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
    LivePagesService service;

    @BeforeEach
    void setUp() {
        modules = mock(FederationModuleRepository.class);
        sources = mock(LivePageSourceRepository.class);
        service = new LivePagesService(modules, sources);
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
}
