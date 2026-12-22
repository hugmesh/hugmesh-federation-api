package net.hugmesh.federation.repository;

import net.hugmesh.federation.model.AuthoredPage;
import org.springframework.data.r2dbc.repository.Modifying;
import org.springframework.data.r2dbc.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.data.repository.reactive.ReactiveCrudRepository;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

/** Reactive store for {@code live_page} (changeset 043). Always keyed by domain. */
public interface AuthoredPageRepository extends ReactiveCrudRepository<AuthoredPage, Long> {

    Flux<AuthoredPage> findByDomainOrderBySlugAsc(String domain);

    Mono<AuthoredPage> findByDomainAndSlug(String domain, String slug);

    Mono<Long> countByDomain(String domain);

    /** Insert, or replace the current revision and bump the version. */
    @Modifying
    @Query("INSERT INTO live_page (domain, slug, title, audience, html, version, updated_by, updated_at) "
            + "VALUES (:domain, :slug, :title, :audience, :html, 1, :by, now()) "
            + "ON CONFLICT (domain, slug) DO UPDATE SET title = :title, audience = :audience, html = :html, "
            + "version = live_page.version + 1, updated_by = :by, updated_at = now()")
    Mono<Long> upsert(@Param("domain") String domain, @Param("slug") String slug, @Param("title") String title,
                      @Param("audience") String audience, @Param("html") String html, @Param("by") String by);

    @Modifying
    @Query("DELETE FROM live_page WHERE domain = :domain AND slug = :slug")
    Mono<Long> remove(@Param("domain") String domain, @Param("slug") String slug);
}
