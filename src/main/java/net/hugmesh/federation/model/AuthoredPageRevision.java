package net.hugmesh.federation.model;

import java.time.Instant;
import org.springframework.data.annotation.Id;
import org.springframework.data.relational.core.mapping.Table;

/** One saved revision of an authored page. */
@Table("live_page_history")
public record AuthoredPageRevision(@Id Long id, String domain, String slug, int version, String title,
                                   String audience, String html, String updatedBy, Instant updatedAt) {
}
