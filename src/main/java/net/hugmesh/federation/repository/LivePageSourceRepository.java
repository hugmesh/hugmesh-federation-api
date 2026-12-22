package net.hugmesh.federation.repository;

import net.hugmesh.federation.model.LivePageSource;
import org.springframework.data.r2dbc.repository.Modifying;
import org.springframework.data.r2dbc.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.data.repository.reactive.ReactiveCrudRepository;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

/** Reactive store for {@code live_page_source} (changeset 042). Always keyed by domain. */
public interface LivePageSourceRepository extends ReactiveCrudRepository<LivePageSource, Long> {

    Flux<LivePageSource> findByDomain(String domain);

    @Modifying
    @Query("INSERT INTO live_page_source (domain, slug, prefer, updated_by, updated_at) "
            + "VALUES (:domain, :slug, :prefer, :by, now()) "
            + "ON CONFLICT (domain, slug) DO UPDATE SET prefer = :prefer, updated_by = :by, updated_at = now()")
    Mono<Long> upsert(@Param("domain") String domain, @Param("slug") String slug,
                      @Param("prefer") String prefer, @Param("by") String by);

    @Modifying
    @Query("DELETE FROM live_page_source WHERE domain = :domain AND slug = :slug")
    Mono<Long> clear(@Param("domain") String domain, @Param("slug") String slug);
}
