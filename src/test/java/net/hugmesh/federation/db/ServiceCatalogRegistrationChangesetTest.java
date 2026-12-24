package net.hugmesh.federation.db;

import static org.assertj.core.api.Assertions.assertThat;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.concurrent.atomic.AtomicInteger;

import liquibase.Contexts;
import liquibase.LabelExpression;
import liquibase.Liquibase;
import liquibase.database.Database;
import liquibase.database.DatabaseFactory;
import liquibase.database.jvm.JdbcConnection;
import liquibase.resource.ClassLoaderResourceAccessor;
import net.hugmesh.commons.testsupport.PostgresTestSupport;
import org.junit.jupiter.api.Test;

/**
 * {@code 048-register-superadmin-service-catalog-module.xml}: the superadmin Service Catalog
 * console is registered as an internal remote-shell, DISABLED (opt-in per mesh), with the
 * SUPERADMIN role and the /superadmin/service-catalog mount; re-running changes nothing, and
 * an operator-inserted row is left alone (hugmesh-generator#1658).
 */
class ServiceCatalogRegistrationChangesetTest extends PostgresTestSupport {

    private static final String MASTER = "db/changelog/db.changelog-master.xml";
    private static final String SLUG = "superadmin-service-catalog";
    private static final AtomicInteger DB_SEQ = new AtomicInteger();
    private static final String RUN = Long.toString(System.nanoTime() % 1_000_000_000L, 36);

    private static String freshDatabase() throws Exception {
        String name = "svc_catalog_" + RUN + "_" + DB_SEQ.incrementAndGet();
        String admin = "jdbc:postgresql://" + POSTGRES.getHost() + ":" + POSTGRES.getFirstMappedPort() + "/"
                + POSTGRES.getDatabaseName();
        try (Connection c = DriverManager.getConnection(admin, POSTGRES.getUsername(), POSTGRES.getPassword());
             Statement s = c.createStatement()) {
            s.executeUpdate("CREATE DATABASE \"" + name + "\"");
        }
        return "jdbc:postgresql://" + POSTGRES.getHost() + ":" + POSTGRES.getFirstMappedPort() + "/" + name;
    }

    private static Connection open(final String url) throws Exception {
        return DriverManager.getConnection(url, POSTGRES.getUsername(), POSTGRES.getPassword());
    }

    private static void migrate(final String url) throws Exception {
        try (Connection c = open(url)) {
            Database db = DatabaseFactory.getInstance().findCorrectDatabaseImplementation(new JdbcConnection(c));
            try (Liquibase lb = new Liquibase(MASTER, new ClassLoaderResourceAccessor(), db)) {
                lb.setChangeLogParameter("json.type", "jsonb");
                lb.update(new Contexts(), new LabelExpression());
            }
        }
    }

    private static String one(final String url, final String sql) throws Exception {
        try (Connection c = open(url); Statement s = c.createStatement(); ResultSet r = s.executeQuery(sql)) {
            return r.next() ? r.getString(1) : null;
        }
    }

    @Test
    void registersTheConsoleDisabledAndInternal() throws Exception {
        String url = freshDatabase();
        migrate(url);
        String where = " FROM federation_modules WHERE slug = '" + SLUG + "'";
        assertThat(one(url, "SELECT COUNT(*)" + where)).isEqualTo("1");
        assertThat(one(url, "SELECT kind" + where)).isEqualTo("remote-shell");
        assertThat(one(url, "SELECT visibility" + where)).isEqualTo("internal");
        assertThat(one(url, "SELECT exposed_module" + where)).isEqualTo("./ServiceCatalog");
        assertThat(one(url, "SELECT enabled::text" + where)).isEqualTo("false");
        String meta = one(url, "SELECT metadata::text" + where);
        assertThat(meta).contains("ROLE_SUPERADMIN").contains("/superadmin/service-catalog");
    }

    @Test
    void runningTheChangelogAgainChangesNothing() throws Exception {
        String url = freshDatabase();
        migrate(url);
        migrate(url);
        assertThat(one(url, "SELECT COUNT(*) FROM federation_modules WHERE slug = '" + SLUG + "'")).isEqualTo("1");
    }
}
