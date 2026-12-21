package io.spiffe.helper.keystore;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.Paths;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

class MountInfoTest {

    // Examples from proc(5) and lines with escaped mount points and several optional fields.
    private static final String ROOT = "22 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw,errors=remount-ro";
    private static final String PROC_EXAMPLE = "36 35 98:0 /mnt1 /mnt2 rw,noatime master:1 - ext3 /dev/root rw,errors=continue";
    private static final String NO_OPTIONAL_FIELDS = "41 22 0:35 / /dev/shm rw - tmpfs tmpfs rw";
    private static final String MANY_OPTIONAL_FIELDS = "50 22 8:3 / /data rw shared:2 master:3 propagate_from:4 - xfs /dev/sda3 rw";
    private static final String BIND_MOUNTED_FILE = "77 59 8:2 /srv/ks.p12 /app/ks.p12 rw,relatime - ext4 /dev/sda2 rw";

    @TempDir
    Path dir;

    @Test
    void mountPoint_readsTheFifthField() throws Exception {
        assertEquals("/", MountInfo.mountPoint(ROOT));
        assertEquals("/mnt2", MountInfo.mountPoint(PROC_EXAMPLE));
        assertEquals("/dev/shm", MountInfo.mountPoint(NO_OPTIONAL_FIELDS));
        assertEquals("/data", MountInfo.mountPoint(MANY_OPTIONAL_FIELDS));
        assertEquals("/app/ks.p12", MountInfo.mountPoint(BIND_MOUNTED_FILE));
    }

    @Test
    void mountPoint_decodesOctalEscapes() throws Exception {
        assertEquals("/mnt/with space", MountInfo.mountPoint(line("/mnt/with\\040space")));
        assertEquals("/tab\there", MountInfo.mountPoint(line("/tab\\011here")));
        assertEquals("/new\nline", MountInfo.mountPoint(line("/new\\012line")));
        assertEquals("/back\\slash", MountInfo.mountPoint(line("/back\\134slash")));
        assertEquals("/ \t\n\\", MountInfo.mountPoint(line("/\\040\\011\\012\\134")));
        assertEquals("/a b/c d", MountInfo.mountPoint(line("/a\\040b/c\\040d")));
        // An escaped space in another field doesn't shift the fields.
        assertEquals("/mnt/x", MountInfo.mountPoint("30 22 8:5 /dir\\040with /mnt/x rw - ext4 /dev/my\\040disk rw"));
    }

    @Test
    void mountPoint_malformedLines_throw() {
        String[] malformed = {
                "",
                "garbage",
                "22 1 8:2 / /",
                // no separator
                "22 1 8:2 / / rw,relatime shared:1 ext4 /dev/sda2 rw",
                // the separator is too early, there is no type, source and super options after it
                "22 1 8:2 / / rw - ext4",
                // ids that aren't numbers
                "x 1 8:2 / / rw - ext4 /dev/sda2 rw",
                "22 y 8:2 / / rw - ext4 /dev/sda2 rw",
                // an empty mount point
                "22 1 8:2 /  rw relatime - ext4 /dev/sda2 rw",
                // escapes that aren't three octal digits, or don't fit a byte
                line("/bad\\04"),
                line("/bad\\"),
                line("/bad\\xyz"),
                line("/bad\\089"),
                line("/bad\\777"),
        };
        for (String line : malformed) {
            assertThrows(IOException.class, () -> MountInfo.mountPoint(line), line);
        }
    }

    @Test
    void isMountPoint_findsTheExactMountPointOnly() throws Exception {
        Path mountInfo = write(ROOT, BIND_MOUNTED_FILE, NO_OPTIONAL_FIELDS, line("/mnt/with\\040space"));

        assertTrue(MountInfo.isMountPoint(Paths.get("/app/ks.p12"), mountInfo));
        assertTrue(MountInfo.isMountPoint(Paths.get("/mnt/with space"), mountInfo));
        assertTrue(MountInfo.isMountPoint(Paths.get("/dev/shm"), mountInfo));
        assertTrue(MountInfo.isMountPoint(Paths.get("/"), mountInfo));
        assertFalse(MountInfo.isMountPoint(Paths.get("/app"), mountInfo));
        assertFalse(MountInfo.isMountPoint(Paths.get("/app/ks.p12.tmp"), mountInfo));
        assertFalse(MountInfo.isMountPoint(Paths.get("/app/ks.p1"), mountInfo));
        assertFalse(MountInfo.isMountPoint(Paths.get("/mnt/with\\040space"), mountInfo));
        assertFalse(MountInfo.isMountPoint(Paths.get("/srv/ks.p12"), mountInfo));
    }

    @Test
    void isMountPoint_anUnusableFile_throws() throws Exception {
        Path app = Paths.get("/app/ks.p12");
        // A malformed line anywhere, even after a match, or a blank one, makes the whole file untrusted.
        Path malformed = write(BIND_MOUNTED_FILE, "this line is not a mountinfo line", ROOT);
        assertThrows(IOException.class, () -> MountInfo.isMountPoint(app, malformed));
        assertThrows(IOException.class, () -> MountInfo.isMountPoint(Paths.get("/other"), malformed));
        Path blank = write(ROOT, "", BIND_MOUNTED_FILE);
        assertThrows(IOException.class, () -> MountInfo.isMountPoint(app, blank));
        Path empty = Files.write(dir.resolve("empty"), new byte[0]);
        assertThrows(IOException.class, () -> MountInfo.isMountPoint(app, empty));
        assertThrows(NoSuchFileException.class, () -> MountInfo.isMountPoint(app, dir.resolve("missing")));
        // A directory can't be read as a file.
        assertThrows(IOException.class, () -> MountInfo.isMountPoint(app, dir));
    }

    @Test
    void isMountPoint_resolvesSymbolicLinksBeforeLooking() throws Exception {
        assumeTrue(Files.exists(MountInfo.MOUNT_INFO), "needs /proc/self/mountinfo");
        Path file = Files.write(dir.resolve("keystore.p12"), new byte[]{1});
        Path link = dir.resolve("link.p12");
        try {
            Files.createSymbolicLink(link, file);
        } catch (IOException | UnsupportedOperationException e) {
            assumeTrue(false, "symbolic links are not supported: " + e);
        }

        assertFalse(MountInfo.isMountPoint(file));
        assertFalse(MountInfo.isMountPoint(link));
        assertTrue(MountInfo.isMountPoint(Paths.get("/")));
    }

    private static String line(String mountPoint) {
        return "30 22 8:5 / " + mountPoint + " rw - ext4 /dev/sda5 rw";
    }

    private Path write(String... lines) throws IOException {
        return Files.write(dir.resolve("mountinfo"), (String.join("\n", lines) + "\n").getBytes(StandardCharsets.UTF_8));
    }
}
