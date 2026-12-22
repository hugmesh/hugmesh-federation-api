package net.hugmesh.federation.model;

import java.time.Instant;
import org.springframework.data.annotation.Id;
import org.springframework.data.relational.core.mapping.Table;

/** A page a domain admin wrote straight into the database (current revision). */
@Table("live_page")
public record AuthoredPage(@Id Long id, String domain, String slug, String title, String audience,
                           String html, int version, String updatedBy, Instant updatedAt) {
}
