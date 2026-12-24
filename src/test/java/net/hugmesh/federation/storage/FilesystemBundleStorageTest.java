package net.hugmesh.federation.storage;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FilesystemBundleStorageTest {

    @TempDir
    Path bundles;

    @Test
    void installsAStagedTreeUnderSlugAndHash() throws Exception {
        Path staging = Files.createTempDirectory("fed-stage-");
        Files.writeString(staging.resolve("index.js"), "export default {};");

        String locator = new FilesystemBundleStorage(bundles).installFromStaging("my-card", "abc123", staging);

        assertEquals("file:" + bundles.resolve("my-card").resolve("abc123"), locator);
        assertEquals("export default {};", Files.readString(bundles.resolve("my-card/abc123/index.js")));
        assertFalse(Files.exists(staging), "the staging copy is consumed");
    }

    /** The service stages under the JVM temp dir; in a container that is a different filesystem from the bundles volume. */
    @Test
    void installsWhenStagingIsOnAnotherFilesystem() throws Exception {
        Path shm = Path.of("/dev/shm");
        if (!Files.isWritable(shm) || Files.getFileStore(shm).equals(Files.getFileStore(bundles))) {
            return; // no second filesystem to test against on this machine
        }
        Path staging = Files.createTempDirectory(shm, "fed-stage-");
        Files.createDirectories(staging.resolve("sub"));
        Files.writeString(staging.resolve("sub/a.txt"), "a");

        new FilesystemBundleStorage(bundles).installFromStaging("my-card", "def456", staging);

        assertTrue(Files.isRegularFile(bundles.resolve("my-card/def456/sub/a.txt")));
        assertFalse(Files.exists(staging));
        assertFalse(Files.exists(bundles.resolve("my-card/def456.partial")));
    }
}
