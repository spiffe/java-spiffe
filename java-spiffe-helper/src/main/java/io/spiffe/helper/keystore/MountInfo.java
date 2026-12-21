package io.spiffe.helper.keystore;

import java.io.BufferedReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

/**
 * Whether a path is a mount point in this process's mount namespace, from {@code /proc/self/mountinfo} (Linux).
 * Anything missing, unreadable or malformed is an {@link IOException}, so callers treat the path as possibly mounted.
 */
final class MountInfo {

    static final Path MOUNT_INFO = Paths.get("/proc/self/mountinfo");

    private static final int MOUNT_POINT_FIELD = 4;
    private static final int MIN_FIELDS = 10;

    private MountInfo() {
    }

    /** Whether {@code path}, resolved through symbolic links, is a mount point; throws if that can't be established. */
    static boolean isMountPoint(final Path path) throws IOException {
        return isMountPoint(path.toRealPath(), MOUNT_INFO);
    }

    /** Whether {@code realPath} (no symbolic links) is listed in {@code mountInfo}; throws if the file is unusable. */
    static boolean isMountPoint(final Path realPath, final Path mountInfo) throws IOException {
        final String wanted = realPath.toString();
        boolean empty = true;
        boolean found = false;
        try (BufferedReader reader = Files.newBufferedReader(mountInfo, StandardCharsets.UTF_8)) {
            String line;
            while ((line = reader.readLine()) != null) {
                empty = false;
                // Keep reading after a match: a malformed line anywhere makes the whole file untrustworthy.
                if (mountPoint(line).equals(wanted)) {
                    found = true;
                }
            }
        }
        if (empty) {
            throw new IOException("no mounts listed in " + mountInfo);
        }
        return found;
    }

    /** The mount point field of a mountinfo line, octal escapes decoded; throws if the line is malformed. */
    static String mountPoint(final String line) throws IOException {
        final String[] fields = line.split(" ", -1);
        if (fields.length < MIN_FIELDS || !isNumber(fields[0]) || !isNumber(fields[1])
                || !hasSeparator(fields) || fields[MOUNT_POINT_FIELD].isEmpty()) {
            throw new IOException("malformed mountinfo line: " + line);
        }
        return decode(fields[MOUNT_POINT_FIELD], line);
    }

    // The optional fields end with a "-" field, after at least the six fixed ones and before the last three.
    private static boolean hasSeparator(final String[] fields) {
        for (int i = 6; i <= fields.length - 4; i++) {
            if (fields[i].equals("-")) {
                return true;
            }
        }
        return false;
    }

    private static boolean isNumber(final String field) {
        if (field.isEmpty()) {
            return false;
        }
        for (int i = 0; i < field.length(); i++) {
            if (field.charAt(i) < '0' || field.charAt(i) > '9') {
                return false;
            }
        }
        return true;
    }

    /** The kernel writes space, tab, newline and backslash as a backslash and three octal digits. */
    private static String decode(final String field, final String line) throws IOException {
        final StringBuilder decoded = new StringBuilder(field.length());
        for (int i = 0; i < field.length(); i++) {
            final char c = field.charAt(i);
            if (c != '\\') {
                decoded.append(c);
                continue;
            }
            if (i + 4 > field.length()) {
                throw new IOException("malformed mountinfo line: " + line);
            }
            int value = 0;
            for (int j = 1; j <= 3; j++) {
                final char digit = field.charAt(i + j);
                if (digit < '0' || digit > '7') {
                    throw new IOException("malformed mountinfo line: " + line);
                }
                value = value * 8 + (digit - '0');
            }
            if (value > 0xff) {
                throw new IOException("malformed mountinfo line: " + line);
            }
            decoded.append((char) value);
            i += 3;
        }
        return decoded.toString();
    }
}
