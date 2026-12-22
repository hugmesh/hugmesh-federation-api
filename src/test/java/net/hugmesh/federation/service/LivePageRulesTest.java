package net.hugmesh.federation.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.Set;
import org.junit.jupiter.api.Test;

class LivePageRulesTest {

    private static final ObjectMapper M = new ObjectMapper();

    private static JsonNode json(String s) throws Exception {
        return M.readTree(s);
    }

    @Test
    void a_module_may_only_use_addresses_under_its_own_slug() {
        assertThat(LivePageRules.ownedBy("wiki", "wiki")).isTrue();
        assertThat(LivePageRules.ownedBy("wiki", "wiki-guide")).isTrue();
        assertThat(LivePageRules.ownedBy("wiki", "about")).isFalse();
        assertThat(LivePageRules.ownedBy("wiki", "wikipedia")).as("a prefix without the hyphen").isFalse();
    }

    @Test
    void a_good_html_page_and_a_good_entry_page_pass() throws Exception {
        assertThat(LivePageRules.problem(json("[{\"slug\":\"wiki-guide\",\"title\":\"Guide\",\"html\":\"<p>hi</p>\"},"
                + "{\"slug\":\"wiki\",\"title\":\"Wiki\",\"audience\":\"members\",\"entry\":\"./Page\"}]"), "wiki")).isNull();
        assertThat(LivePageRules.problem(null, "wiki")).as("no pages is fine").isNull();
    }

    @Test
    void it_refuses_another_modules_address_a_clash_a_bad_audience_and_both_or_neither_body() throws Exception {
        assertThat(LivePageRules.problem(json("[{\"slug\":\"about\",\"title\":\"x\",\"html\":\"a\"}]"), "wiki"))
                .contains("must be 'wiki'");
        assertThat(LivePageRules.problem(json("[{\"slug\":\"wiki\",\"title\":\"a\",\"html\":\"a\"},"
                + "{\"slug\":\"wiki\",\"title\":\"b\",\"html\":\"b\"}]"), "wiki")).contains("used twice");
        assertThat(LivePageRules.problem(json("[{\"slug\":\"wiki\",\"title\":\"a\",\"audience\":\"everyone\",\"html\":\"a\"}]"),
                "wiki")).contains("audience");
        assertThat(LivePageRules.problem(json("[{\"slug\":\"wiki\",\"title\":\"a\"}]"), "wiki")).contains("exactly one");
        assertThat(LivePageRules.problem(json("[{\"slug\":\"wiki\",\"title\":\"a\",\"html\":\"a\",\"entry\":\"b\"}]"),
                "wiki")).contains("exactly one");
    }

    @Test
    void it_enforces_the_same_limits_as_the_static_editor() throws Exception {
        String longTitle = "t".repeat(LivePageRules.TITLE_MAX + 1);
        assertThat(LivePageRules.problem(json("[{\"slug\":\"wiki\",\"title\":\"" + longTitle + "\",\"html\":\"a\"}]"), "wiki"))
                .contains("title");
        String bigBody = "x".repeat(LivePageRules.HTML_MAX + 1);
        assertThat(LivePageRules.problem(json("[{\"slug\":\"wiki\",\"title\":\"a\",\"html\":\"" + bigBody + "\"}]"), "wiki"))
                .contains("html");
        StringBuilder many = new StringBuilder("[");
        for (int i = 0; i <= LivePageRules.MAX_PAGES; i++) {
            many.append(i == 0 ? "" : ",").append("{\"slug\":\"wiki-").append(i).append("\",\"title\":\"a\",\"html\":\"a\"}");
        }
        assertThat(LivePageRules.problem(json(many.append("]").toString()), "wiki")).contains("at most");
        assertThat(LivePageRules.problem(json("[{\"slug\":\"wiki\",\"title\":\"a\",\"entry\":\"../../etc\\u0020x\"}]"), "wiki"))
                .contains("entry");
    }

    @Test
    void the_server_never_hands_a_body_to_a_visitor_the_audience_excludes() {
        Set<String> none = Set.of();
        assertThat(LivePageRules.visibleTo("public", false, none)).isTrue();
        assertThat(LivePageRules.visibleTo("guests", false, none)).isTrue();
        assertThat(LivePageRules.visibleTo("guests", true, Set.of("USER"))).as("guests = signed-out only").isFalse();
        assertThat(LivePageRules.visibleTo("members", false, none)).isFalse();
        assertThat(LivePageRules.visibleTo("members", true, Set.of("USER"))).isTrue();
        assertThat(LivePageRules.visibleTo("mod", true, Set.of("USER"))).isFalse();
        assertThat(LivePageRules.visibleTo("mod", true, Set.of("ADMIN"))).as("staff outrank mod").isTrue();
        assertThat(LivePageRules.visibleTo("admin", true, Set.of("MOD"))).isFalse();
        assertThat(LivePageRules.visibleTo("superadmin", true, Set.of("ADMIN"))).isFalse();
        assertThat(LivePageRules.visibleTo("superadmin", true, Set.of("SUPERADMIN"))).isTrue();
        assertThat(LivePageRules.visibleTo("nonsense", true, Set.of("SUPERADMIN"))).as("an unknown audience is nobody").isFalse();
    }
}
