package net.hugmesh.federation.web;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webtestclient.autoconfigure.AutoConfigureWebTestClient;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.reactive.server.WebTestClient;
import net.hugmesh.federation.model.ModerationRequest;
import net.hugmesh.federation.repository.ModerationRequestRepository;
import net.hugmesh.commons.testsupport.PostgresTestSupport;
import net.hugmesh.federation.testsupport.TestIssuer;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * {@code GET /api/federation/moderation/instance-blocks}: the INTERNAL read of the tuwunel
 * instance-block apply job (hugmesh-generator#564), through the REAL filter chain in
 * multi-issuer mode against the REAL R2DBC repository.
 *
 * <ul>
 *   <li><b>WHAT IS IN FORCE</b> — the latest approved block or un-block per server
 *       decides; open and denied rows change nothing; every brand's rows count (one
 *       homeserver).</li>
 *   <li><b>GATE</b> — ROLE_SERVICE (the job's machine account) and ADMIN read it; a MOD
 *       is 403 (this is not the mod-only moderation catch-all); anonymous is 401.</li>
 * </ul>
 */
@SpringBootTest
@AutoConfigureWebTestClient
@ActiveProfiles("test")
class ModerationInstanceBlocksInForceTest extends PostgresTestSupport {

    private static final TestIssuer BRANDX = new TestIssuer();
    private static final TestIssuer BRANDY = new TestIssuer();

    @DynamicPropertySource
    static void tenancy(DynamicPropertyRegistry reg) {
        reg.add("app.tenancy.issuers",
                () -> BRANDX.issuerUri() + "=brandx," + BRANDY.issuerUri() + "=brandy");
    }

    @AfterAll
    static void stopIssuers() {
        BRANDX.close();
        BRANDY.close();
    }

    @Autowired WebTestClient web;
    @Autowired ModerationRequestRepository requests;

    @BeforeEach
    void clean() {
        requests.deleteAll().block();
    }

    private void row(String kind, String target, String status, String domain, long epochSecond) {
        ModerationRequest r = new ModerationRequest();
        r.setRequester("mod-1");
        r.setKind(kind);
        r.setTarget(target);
        r.setStatus(status);
        r.setDomain(domain);
        r.setTs(Instant.ofEpochSecond(epochSecond));
        requests.save(r).block();
    }

    private WebTestClient.ResponseSpec get(TestIssuer brand, List<String> roles) {
        return web.get().uri("/api/federation/moderation/instance-blocks")
                .header("Authorization", "Bearer " + brand.mint("caller", roles))
                .exchange();
    }

    @SuppressWarnings("unchecked")
    private List<Map<String, Object>> list(TestIssuer brand, List<String> roles) {
        return (List<Map<String, Object>>) (List<?>) get(brand, roles)
                .expectStatus().isOk()
                .expectBodyList(Map.class).returnResult().getResponseBody();
    }

    @Test
    void service_readsTheServersInForce_latestApprovedDecisionWins_everyBrand() {
        row("instance-block", "evil.example", "approved", "brandx", 100);
        row("instance-unblock", "evil.example", "approved", "brandy", 200);   // lifted later
        row("instance-block", "spam.example", "approved", "brandy", 150);
        row("instance-unblock", "spam.example", "referred", "brandx", 300);   // still open: no effect
        row("instance-block", "maybe.example", "referred", "brandx", 100);    // not decided
        row("instance-block", "nope.example", "denied", "brandx", 100);       // denied
        row("user-removal", "someone", "approved", "brandx", 100);            // another kind

        List<Map<String, Object>> in = list(BRANDX, List.of("service"));

        assertThat(in).extracting(m -> m.get("server")).containsExactly("spam.example");
        assertThat(in.get(0).get("domain")).isEqualTo("brandy");
    }

    @Test
    void admin_mayRead() {
        row("instance-block", "evil.example", "approved", "brandx", 100);
        assertThat(list(BRANDY, List.of("admin"))).hasSize(1);
    }

    @Test
    void mod_isForbidden() {
        get(BRANDX, List.of("mod")).expectStatus().isForbidden();
    }

    @Test
    void anonymous_isUnauthorized() {
        web.get().uri("/api/federation/moderation/instance-blocks").exchange()
                .expectStatus().isUnauthorized();
    }
}
