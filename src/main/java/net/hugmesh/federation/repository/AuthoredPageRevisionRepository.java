package net.hugmesh.federation.repository;

import net.hugmesh.federation.model.AuthoredPageRevision;
import org.springframework.data.r2dbc.repository.Modifying;
import org.springframework.data.r2dbc.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.data.repository.reactive.ReactiveCrudRepository;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

/** Reactive store for {@code live_page_history} (changeset 043). */
public interface AuthoredPageRevisionRepository extends ReactiveCrudRepository<AuthoredPageRevision, Long> {

    Flux<AuthoredPageRevision> findByDomainAndSlugOrderByVersionDesc(String domain, String slug);

    Mono<AuthoredPageRevision> findByDomainAndSlugAndVersion(String domain, String slug, int version);

    /** Copy the page's CURRENT revision into the history (called right after each save). */
    @Modifying
    @Query("INSERT INTO live_page_history (domain, slug, version, title, audience, html, updated_by, updated_at) "
            + "SELECT domain, slug, version, title, audience, html, updated_by, updated_at FROM live_page "
            + "WHERE domain = :domain AND slug = :slug ON CONFLICT (domain, slug, version) DO NOTHING")
    Mono<Long> snapshot(@Param("domain") String domain, @Param("slug") String slug);
}
