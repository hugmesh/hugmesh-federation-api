package net.hugmesh.federation.model;

import java.time.Instant;
import org.springframework.data.annotation.Id;
import org.springframework.data.relational.core.mapping.Table;

/** A domain's choice of which copy of a page to show: {@code static} (default) or {@code live}. */
@Table("live_page_source")
public record LivePageSource(@Id Long id, String domain, String slug, String prefer,
                             String updatedBy, Instant updatedAt) {
}
