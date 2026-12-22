package net.hugmesh.federation.service;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * The rules for a page a live federated module contributes (hugmesh-generator#1603).
 *
 * <p>A module lists its pages under {@code metadata.pages}: {@code slug}, {@code title},
 * {@code audience}, and exactly one of {@code html} (a body the shell renders in its sandboxed
 * frame) or {@code entry} (a component the module exposes). The limits are the same ones the
 * static pages editor enforces, so a page means the same thing whichever way it arrived.
 *
 * <p>A module may only use slugs under its OWN slug ({@code <module>} or {@code <module>-*}):
 * it can never claim {@code about}, {@code login} or another module's address.
 */
public final class LivePageRules {

    public static final int MAX_PAGES = 12;
    public static final int TITLE_MAX = 60;
    public static final int HTML_MAX = 64 * 1024;
    public static final int ENTRY_MAX = 200;
    public static final String DEFAULT_AUDIENCE = "public";
    public static final List<String> AUDIENCES =
            List.of("public", "guests", "members", "mod", "admin", "superadmin");
    public static final Set<String> SOURCES = Set.of("static", "live");

    private static final Pattern SLUG = Pattern.compile("^[a-z0-9][a-z0-9-]{0,39}$");
    private static final Pattern ENTRY = Pattern.compile("^[A-Za-z0-9_./-]+$");

    private LivePageRules() {
    }

    /** True when {@code slug} is the module's own address or one under it. */
    public static boolean ownedBy(String moduleSlug, String slug) {
        return slug != null && moduleSlug != null
                && (slug.equals(moduleSlug) || slug.startsWith(moduleSlug + "-"));
    }

    /** The first problem with a {@code metadata.pages} value, or null when it is acceptable. */
    public static String problem(JsonNode pages, String moduleSlug) {
        if (pages == null || pages.isNull()) {
            return null;
        }
        if (!pages.isArray()) {
            return "metadata.pages must be an array";
        }
        if (pages.size() > MAX_PAGES) {
            return "metadata.pages holds at most " + MAX_PAGES + " pages";
        }
        java.util.Set<String> seen = new java.util.HashSet<>();
        for (JsonNode p : pages) {
            String why = pageProblem(p, moduleSlug);
            if (why != null) {
                return why;
            }
            if (!seen.add(p.get("slug").asText())) {
                return "the page address '" + p.get("slug").asText() + "' is used twice";
            }
        }
        return null;
    }

    /** A page a domain admin writes directly: same limits, any address, html only. Null when fine. */
    public static String authoredProblem(String slug, String title, String audience, String html) {
        com.fasterxml.jackson.databind.node.ObjectNode n = new com.fasterxml.jackson.databind.ObjectMapper().createObjectNode();
        n.put("slug", slug == null ? "" : slug);
        n.put("title", title == null ? "" : title);
        if (audience != null) {
            n.put("audience", audience);
        }
        if (html == null) {
            return "page '" + slug + "' needs html";
        }
        n.put("html", html);
        return pageProblem(n, null);
    }

    private static String pageProblem(JsonNode p, String moduleSlug) {
        if (p == null || !p.isObject()) {
            return "each page must be an object";
        }
        String slug = text(p, "slug");
        if (slug == null || !SLUG.matcher(slug).matches()) {
            return "the page address '" + slug + "' must be lower-case letters, digits and hyphens (1-40)";
        }
        if (moduleSlug != null && !ownedBy(moduleSlug, slug)) {
            return "the page address '" + slug + "' must be '" + moduleSlug + "' or start with '" + moduleSlug + "-'";
        }
        String title = text(p, "title");
        if (title == null || title.isBlank() || title.trim().length() > TITLE_MAX) {
            return "page '" + slug + "' needs a title of at most " + TITLE_MAX + " characters";
        }
        JsonNode aud = p.get("audience");
        if (aud != null && !aud.isNull() && (!aud.isTextual() || !AUDIENCES.contains(aud.asText()))) {
            return "page '" + slug + "' audience must be one of " + AUDIENCES;
        }
        boolean hasHtml = p.hasNonNull("html");
        boolean hasEntry = p.hasNonNull("entry");
        if (hasHtml == hasEntry) {
            return "page '" + slug + "' needs exactly one of html or entry";
        }
        if (hasHtml && (!p.get("html").isTextual() || p.get("html").asText().length() > HTML_MAX)) {
            return "page '" + slug + "' html must be text of at most " + HTML_MAX + " characters";
        }
        if (hasEntry && (!p.get("entry").isTextual() || p.get("entry").asText().length() > ENTRY_MAX
                || !ENTRY.matcher(p.get("entry").asText()).matches())) {
            return "page '" + slug + "' entry must be a module path (letters, digits, / . _ -)";
        }
        return null;
    }

    private static String text(JsonNode n, String field) {
        JsonNode v = n.get(field);
        return v != null && v.isTextual() ? v.asText() : null;
    }

    /**
     * Whether a visitor of this standing may be handed a page of this audience. The server decides,
     * so an anonymous visitor never receives the body of a members-only page.
     */
    public static boolean visibleTo(String audience, boolean authenticated, Set<String> roles) {
        String a = audience == null || audience.isBlank() ? DEFAULT_AUDIENCE : audience;
        boolean superadmin = roles.contains("SUPERADMIN");
        boolean admin = superadmin || roles.contains("ADMIN");
        boolean mod = admin || roles.contains("MOD");
        return switch (a) {
            case "public" -> true;
            case "guests" -> !authenticated;
            case "members" -> authenticated;
            case "mod" -> authenticated && mod;
            case "admin" -> authenticated && admin;
            case "superadmin" -> authenticated && superadmin;
            default -> false;
        };
    }
}
