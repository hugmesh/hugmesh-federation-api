package net.hugmesh.federation.repository;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.r2dbc.test.autoconfigure.DataR2dbcTest;
import org.springframework.context.annotation.Import;
import net.hugmesh.federation.config.R2dbcConvertersConfig;
import net.hugmesh.federation.model.FederationModule;
import net.hugmesh.federation.support.TestDatabaseConfig;

import java.util.List;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * R2DBC slice over H2 (PostgreSQL-compat) with the REAL Liquibase changelog
 * applied (TestDatabaseConfig). Validates the entity mapping + derived queries
 * against the production DDL, including the {@code clob}-as-String metadata
 * round-trip and the {@code timestamp -> Instant} converters. Mirrors admin-bff's
 * RouteAccessRepositoryTest.
 */
@DataR2dbcTest
@Import({TestDatabaseConfig.class, R2dbcConvertersConfig.class})
class FederationModuleRepositoryTest {

    private static final Pattern BRANDED_REMOTE_ENTRY =
            Pattern.compile("^http://[a-z0-9]+-[a-z0-9-]+:8080/remoteEntry\\.json$");

    @Autowired FederationModuleRepository repo;

    @Test
    void seededModules_areLoadable_andOrdered() {
        // Liquibase 010-2 seeds host/login/admin/remote-fragment.
        List<FederationModule> all = repo.findAllByEnabledTrueOrderByKindAscSlugAsc()
                .collectList().block();
        assertThat(all).isNotEmpty();
        assertThat(all).extracting(FederationModule::getSlug)
                .contains("host", "login", "admin", "remote-fragment");

        FederationModule host = repo.findBySlug("host").block();
        assertThat(host).isNotNull();
        assertThat(host.getKind()).isEqualTo("host");
        assertThat(host.getCircuitState()).isEqualTo("closed");
        // metadata jsonb/clob round-trips as a String (no r2dbc JSONB codec).
        assertThat(host.getMetadata()).contains("shell");
        // timestamp -> Instant converter applied.
        assertThat(host.getCreatedAt()).isNotNull();
    }

    @Test
    void forumModule_isRegistered_andShaped() {
        // Changeset 022 registers the phpBB forum as a federation module:
        // slug='forum', kind='remote-shell', visibility='internal', mounted at
        // /social/forum, requiring the 'forum' role. (Its successful presence also
        // proves changeset 021 applied — the whole changelog must run for the
        // slice DB to come up.)
        FederationModule forum = repo.findBySlug("forum").block();
        assertThat(forum).isNotNull();
        assertThat(forum.getKind()).isEqualTo("remote-shell");
        assertThat(forum.getVisibility()).isEqualTo("internal");
        assertThat(forum.isEnabled()).isTrue();
        assertThat(forum.getCircuitState()).isEqualTo("closed");
        assertThat(forum.getExposedModule()).isEqualTo("./routes");
        // metadata (jsonb/clob round-trips as String) carries the role + mount path.
        assertThat(forum.getMetadata()).contains("\"requiresRole\":\"forum\"");
        assertThat(forum.getMetadata()).contains("\"mountAt\":\"/social/forum\"");
        // Platform/first-party module — no owner.
        assertThat(forum.getOwnerUserId()).isNull();
        // 022 seeds the hugmesh host directly; 041 only repoints a row seeded with
        // the pre-rebrand host (see RebrandRemoteEntryMigrationTest).
        assertThat(forum.getRemoteEntryUrl())
                .isEqualTo("http://hugmesh-forum-ui:8080/remoteEntry.json");
    }

    @Test
    void noSeededModule_pointsAtAPreRebrandHost() {
        // REBRAND DRIFT-GUARD. Every sibling-UI remote entry has the shape
        // http://<brand>-<service>:8080/remoteEntry.json, and the only brand allowed in
        // that position is hugmesh. If a future changeset seeds (or reverts to) any other
        // brand prefix, this fails. Rows of other shapes (the host's "/", the unprefixed
        // login/admin hosts, remote-fragment's /fragment entry, the vanity
        // /_fragments/... paths) are out of scope.
        List<FederationModule> all = repo.findAll().collectList().block();
        assertThat(all).isNotEmpty();
        List<String> branded = all.stream()
                .map(FederationModule::getRemoteEntryUrl)
                .filter(u -> u != null && BRANDED_REMOTE_ENTRY.matcher(u).matches())
                .toList();
        // forum, mastodon, matrix, games, wiki, mod, apidocs, user, owncast, tube,
        // character-forge, character-studio, home, superadmin-service-catalog.
        assertThat(branded).hasSize(14);
        assertThat(branded).allSatisfy(u -> assertThat(u).startsWith("http://hugmesh-"));
    }

    @Test
    void optionalServiceModules_areRegistered_andShaped() {
        // Changesets 023/024/025 register the OPTIONAL federated services
        // (akkoma=mastodon, tuwunel=matrix, games) mirroring the 022 forum row:
        // kind='remote-shell', visibility='internal', enabled, circuit-closed,
        // platform-owned, with metadata carrying requiresRole + the apex mountAt.
        // Their presence proves the three new changesets applied cleanly (the whole
        // changelog must run for the slice DB to come up).
        assertOptionalService("mastodon", "Mastodon (Akkoma)", "mastodon", "/social/mastodon");
        assertOptionalService("matrix", "Matrix (Tuwunel)", "matrix", "/social/matrix");
        // games carries the explicit ROLE_GAMES role token + /games apex mount.
        assertOptionalService("games", "Games", "ROLE_GAMES", "/games");
    }

    @Test
    void characterForgeModule_isRegisteredInert_andShaped() {
        // Changeset 038 registers the Character Forge (3D) remote DEFAULT-OFF:
        // kind='remote-shell', visibility='internal', enabled=FALSE (optional
        // service — flipped on install), ROLE_USER floor, mounted at
        // /character-forge. Its presence proves changeset 038 applied.
        //
        // 038 seeds the hugmesh host directly; 039 only repoints a row seeded with the
        // pre-rebrand host (see RebrandRemoteEntryMigrationTest). The 'character-forge'
        // SLUG / mountAt stay frozen; only the sibling service's brand prefix moved.
        FederationModule forge = repo.findBySlug("character-forge").block();
        assertThat(forge).isNotNull();
        assertThat(forge.getDisplayName()).isEqualTo("Character Forge (3D)");
        assertThat(forge.getKind()).isEqualTo("remote-shell");
        assertThat(forge.getVisibility()).isEqualTo("internal");
        assertThat(forge.isEnabled()).isFalse();
        assertThat(forge.getCircuitState()).isEqualTo("closed");
        assertThat(forge.getRemoteEntryUrl())
                .isEqualTo("http://hugmesh-character-forge-ui:8080/remoteEntry.json");
        assertThat(forge.getExposedModule()).isEqualTo("./routes");
        assertThat(forge.getMetadata()).contains("\"requiresRole\":\"ROLE_USER\"");
        assertThat(forge.getMetadata()).contains("\"mountAt\":\"/character-forge\"");
        // Platform/first-party module — no owner.
        assertThat(forge.getOwnerUserId()).isNull();

        // Registered INERT: the enabled-only manifest finder must NOT surface it.
        List<FederationModule> enabled = repo.findAllByEnabledTrueOrderByKindAscSlugAsc()
                .collectList().block();
        assertThat(enabled).extracting(FederationModule::getSlug)
                .doesNotContain("character-forge");
    }

    @Test
    void homeModule_isOffByDefault_visibleToItsUsers_andNeverOnTheShellsHomePage() {
        FederationModule home = repo.findBySlug("home").block();
        assertThat(home).isNotNull();
        assertThat(home.isEnabled()).isFalse();
        // 'internal' would hide it from everyone but admins; its users hold ROLE_HOME.
        assertThat(home.getVisibility()).isEqualTo("public");
        assertThat(home.getExposedModule()).isEqualTo("./Home");
        assertThat(home.getRemoteEntryUrl()).isEqualTo("http://hugmesh-home-ui:8080/remoteEntry.json");
        assertThat(home.getMetadata()).contains("\"mountAt\":\"/building\"");
        assertThat(home.getMetadata()).contains("\"requiresRole\":\"home\"");
        // It lands in the domain the other first-party modules are in.
        assertThat(home.getDomain()).isEqualTo(repo.findBySlug("forum").block().getDomain());
    }

    private void assertOptionalService(String slug, String displayName,
                                       String requiresRole, String mountAt) {
        FederationModule m = repo.findBySlug(slug).block();
        assertThat(m).as("changeset registers slug=%s", slug).isNotNull();
        assertThat(m.getDisplayName()).isEqualTo(displayName);
        assertThat(m.getKind()).isEqualTo("remote-shell");
        assertThat(m.getVisibility()).isEqualTo("internal");
        assertThat(m.isEnabled()).isTrue();
        assertThat(m.getCircuitState()).isEqualTo("closed");
        assertThat(m.getExposedModule()).isEqualTo("./routes");
        // metadata (jsonb/clob round-trips as String) carries the role + mount path.
        assertThat(m.getMetadata()).contains("\"requiresRole\":\"" + requiresRole + "\"");
        assertThat(m.getMetadata()).contains("\"mountAt\":\"" + mountAt + "\"");
        // Platform/first-party module — no owner.
        assertThat(m.getOwnerUserId()).isNull();
    }

    @Test
    void insertUpdateDelete_roundTrip() {
        FederationModule m = new FederationModule();
        m.setSlug("test-remote");
        m.setDisplayName("Test Remote");
        m.setKind("remote-shell");
        m.setRemoteEntryUrl("http://test:8080/remoteEntry.json");
        m.setExposedModule("./Test");
        m.setOwnerUserId("casdoor-user-1");
        m.setVersion("1.0.0");
        m.setContentHash("deadbeef");
        m.setVisibility("internal");
        m.setEnabled(true);
        m.setCircuitState("closed");
        m.setMetadata("{\"k\":1}");

        FederationModule saved = repo.save(m).block();
        assertThat(saved.getId()).isNotNull();

        FederationModule got = repo.findBySlug("test-remote").block();
        assertThat(got.getOwnerUserId()).isEqualTo("casdoor-user-1");
        assertThat(got.getVisibility()).isEqualTo("internal");
        assertThat(got.getContentHash()).isEqualTo("deadbeef");

        got.setCircuitState("open");
        repo.save(got).block();
        assertThat(repo.findBySlug("test-remote").block().getCircuitState()).isEqualTo("open");

        // circuit-open rows are excluded from the closed-only manifest finder.
        List<FederationModule> closed = repo
                .findAllByEnabledTrueAndCircuitStateOrderByKindAscSlugAsc("closed")
                .collectList().block();
        assertThat(closed).extracting(FederationModule::getSlug).doesNotContain("test-remote");

        repo.delete(got).block();
        assertThat(repo.findBySlug("test-remote").block()).isNull();
    }

    @Test
    void ownerScopedListing() {
        FederationModule m = new FederationModule();
        m.setSlug("owned-1");
        m.setDisplayName("Owned");
        m.setKind("remote-shell");
        m.setRemoteEntryUrl("http://owned:8080/remoteEntry.json");
        m.setVersion("1.0.0");
        m.setVisibility("public");
        m.setEnabled(true);
        m.setCircuitState("closed");
        m.setOwnerUserId("owner-x");
        repo.save(m).block();

        List<FederationModule> owned = repo.findByOwnerUserId("owner-x").collectList().block();
        assertThat(owned).hasSize(1);
        assertThat(owned.get(0).getSlug()).isEqualTo("owned-1");
    }
}
