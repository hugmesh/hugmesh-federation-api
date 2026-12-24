package net.hugmesh.federation.web;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webtestclient.autoconfigure.AutoConfigureWebTestClient;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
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

import static org.assertj.core.api.Assertions.assertThat;

/**
 * {@code POST /api/federation/moderation/instance-block}: a moderator's Matrix instance
 * block, filed straight into the admins' queue (hugmesh-federation-api#7, operator choice
 * 2026-12-23: one request per server, none filed when one is already open, straight to
 * admins to decide, and the block reply names the request). Driven through the REAL
 * production filter chain in multi-issuer mode against the REAL R2DBC repository, like
 * {@link ModerationRecommendInstanceBlockRoleGateTest}.
 *
 * <ul>
 *   <li><b>FILE</b> — no open request: 201, one row, {@code referred}, the moderator as
 *       requester and referrer, the target lower-cased without its trailing dot, the
 *       caller's own brand.</li>
 *   <li><b>ONE PER SERVER</b> — the same block again (any case): 200, the same row, still
 *       one row.</li>
 *   <li><b>JOINS A USER'S RECOMMENDATION</b> — an open {@code recommended} row for the
 *       server is referred with the moderator as referrer; no second row.</li>
 *   <li><b>ONLY OPEN ROWS COUNT</b> — a decided row, or another brand's open row, does not
 *       stop a new request.</li>
 *   <li><b>GATE</b> — a platform-only caller is 403 and anonymous is 401; neither writes.</li>
 * </ul>
 */
@SpringBootTest
@AutoConfigureWebTestClient
@ActiveProfiles("test")
class ModerationModeratorInstanceBlockTest extends PostgresTestSupport {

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

    private WebTestClient.ResponseSpec block(TestIssuer brand, String sub, List<String> roles,
                                             String target) {
        return web.post().uri("/api/federation/moderation/instance-block")
                .header("Authorization", "Bearer " + brand.mint(sub, roles))
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{\"target\":\"" + target + "\",\"reason\":\"spam wave\"}")
                .exchange();
    }

    private List<ModerationRequest> rows() {
        return requests.findAllByOrderByTsDesc().collectList().block();
    }

    private ModerationRequest stored(String status, String target, String domain) {
        ModerationRequest r = new ModerationRequest();
        r.setRequester("someone");
        r.setKind("instance-block");
        r.setTarget(target);
        r.setStatus(status);
        r.setDomain(domain);
        r.setTs(Instant.now());
        return requests.save(r).block();
    }

    @Test
    void noOpenRequest_201_referredRow_moderatorIsRequesterAndReferrer_normalisedTarget() {
        ModerationRequest body = block(BRANDX, "mod-1", List.of("mod"), "Evil.Example.")
                .expectStatus().isCreated()
                .expectBody(ModerationRequest.class).returnResult().getResponseBody();

        List<ModerationRequest> all = rows();
        assertThat(all).hasSize(1);
        ModerationRequest r = all.get(0);
        assertThat(body).isNotNull();
        assertThat(body.getId()).isEqualTo(r.getId());
        assertThat(r.getKind()).isEqualTo("instance-block");
        assertThat(r.getTarget()).isEqualTo("evil.example");
        assertThat(r.getStatus()).isEqualTo("referred");
        assertThat(r.getRequester()).isEqualTo("mod-1");
        assertThat(r.getModReferrer()).isEqualTo("mod-1");
        assertThat(r.getReason()).isEqualTo("spam wave");
        assertThat(r.getDomain()).isEqualTo("brandx");
    }

    @Test
    void sameServerAgain_200_sameRow_noSecondRow() {
        ModerationRequest first = block(BRANDX, "mod-1", List.of("mod"), "evil.example")
                .expectStatus().isCreated()
                .expectBody(ModerationRequest.class).returnResult().getResponseBody();
        ModerationRequest again = block(BRANDX, "mod-2", List.of("mod"), "EVIL.example")
                .expectStatus().isOk()
                .expectBody(ModerationRequest.class).returnResult().getResponseBody();

        assertThat(first).isNotNull();
        assertThat(again).isNotNull();
        assertThat(again.getId()).isEqualTo(first.getId());
        assertThat(rows()).hasSize(1);
        assertThat(rows().get(0).getModReferrer()).isEqualTo("mod-1");
    }

    @Test
    void openRecommendation_isReferredByTheModerator_noSecondRow() {
        ModerationRequest rec = stored("recommended", "evil.example", "brandx");

        ModerationRequest body = block(BRANDX, "mod-1", List.of("mod"), "evil.example")
                .expectStatus().isOk()
                .expectBody(ModerationRequest.class).returnResult().getResponseBody();

        assertThat(body).isNotNull();
        assertThat(body.getId()).isEqualTo(rec.getId());
        List<ModerationRequest> all = rows();
        assertThat(all).hasSize(1);
        assertThat(all.get(0).getStatus()).isEqualTo("referred");
        assertThat(all.get(0).getModReferrer()).isEqualTo("mod-1");
        assertThat(all.get(0).getRequester()).isEqualTo("someone");
    }

    @Test
    void decidedRow_doesNotStopANewRequest() {
        stored("approved", "evil.example", "brandx");
        stored("denied", "evil.example", "brandx");

        block(BRANDX, "admin-1", List.of("admin"), "evil.example").expectStatus().isCreated();

        assertThat(rows()).hasSize(3);
        assertThat(rows()).filteredOn(r -> "referred".equals(r.getStatus())).hasSize(1);
    }

    @Test
    void anotherBrandsOpenRow_doesNotCount_newRowInOwnBrand() {
        ModerationRequest other = stored("referred", "evil.example", "brandy");

        block(BRANDX, "mod-1", List.of("mod"), "evil.example").expectStatus().isCreated();

        assertThat(rows()).hasSize(2);
        assertThat(requests.findById(other.getId()).block().getModReferrer()).isNull();
        assertThat(rows()).filteredOn(r -> "brandx".equals(r.getDomain())).hasSize(1);
    }

    @Test
    void platformOnlyCaller_isForbidden_noRow() {
        block(BRANDX, "matrix-user", List.of("matrix"), "evil.example").expectStatus().isForbidden();
        assertThat(rows()).isEmpty();
    }

    @Test
    void anonymous_isUnauthorized_noRow() {
        web.post().uri("/api/federation/moderation/instance-block")
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{\"target\":\"evil.example\"}")
                .exchange()
                .expectStatus().isUnauthorized();
        assertThat(rows()).isEmpty();
    }

    @Test
    void blankTargetAfterNormalising_isBadRequest_noRow() {
        block(BRANDX, "mod-1", List.of("mod"), ".").expectStatus().isBadRequest();
        assertThat(rows()).isEmpty();
    }
}
