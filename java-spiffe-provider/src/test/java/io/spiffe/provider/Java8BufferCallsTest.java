package io.spiffe.provider;

import org.junit.jupiter.api.Test;

import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * The classes target Java 8 but are compiled by a newer JDK without {@code --release 8}. A call such as
 * {@code byteBuffer.position(int)} then resolves to the covariant method that Java 9 added, whose descriptor
 * returns {@code ByteBuffer}. Java 8 does not have it and throws {@code NoSuchMethodError}. This test reads the
 * constant pool of the compiled classes and fails on such a reference, which {@code javap -c} would show.
 */
class Java8BufferCallsTest {

    private static final Set<String> COVARIANT_IN_JAVA_9 = new HashSet<>(
            Arrays.asList("position", "limit", "mark", "reset", "clear", "flip", "rewind"));

    // Calls the Java 9 method when compiled without --release 8, as a control for the scanner.
    @SuppressWarnings("unused")
    static final class Covariant {
        static void reposition(ByteBuffer buffer) {
            buffer.position(0);
        }
    }

    @Test
    void providerClassesReferenceNoCovariantBufferMethods() throws Exception {
        Path classes = Paths.get(RevalidatingSslEngine.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        List<String> offending = new ArrayList<>();
        try (Stream<Path> files = Files.walk(classes.resolve("io/spiffe/provider"))) {
            for (Path file : files.filter(f -> f.toString().endsWith(".class")).collect(Collectors.toList())) {
                try (InputStream in = Files.newInputStream(file)) {
                    offending.addAll(covariantBufferReferences(in).stream()
                            .map(r -> file.getFileName() + " -> " + r).collect(Collectors.toList()));
                }
            }
        }
        assertTrue(offending.isEmpty(), () -> "Java 9 only buffer methods referenced: " + offending);
    }

    @Test
    void theScannerFindsTheCovariantCallWhenTheCompilerEmitsIt() throws Exception {
        assumeTrue(Integer.parseInt(System.getProperty("java.specification.version").replaceFirst("^1\\.", "")) >= 9);
        try (InputStream in = Covariant.class.getResourceAsStream("Java8BufferCallsTest$Covariant.class")) {
            assertEquals(Arrays.asList("java/nio/ByteBuffer.position:(I)Ljava/nio/ByteBuffer;"),
                    covariantBufferReferences(in));
        }
    }

    // The Methodref entries of a class file that name a buffer method with a return type other than Buffer.
    static List<String> covariantBufferReferences(InputStream classFile) throws IOException {
        DataInputStream in = new DataInputStream(classFile);
        in.readInt();
        in.readUnsignedShort();
        in.readUnsignedShort();
        int count = in.readUnsignedShort();
        Map<Integer, String> utf8 = new HashMap<>();
        Map<Integer, Integer> classNames = new HashMap<>();
        Map<Integer, int[]> nameAndTypes = new HashMap<>();
        List<int[]> methodRefs = new ArrayList<>();
        for (int i = 1; i < count; i++) {
            int tag = in.readUnsignedByte();
            switch (tag) {
                case 1:
                    utf8.put(i, in.readUTF());
                    break;
                case 3: case 4: case 9: case 10: case 11: case 17: case 18:
                    int first = in.readUnsignedShort();
                    int second = in.readUnsignedShort();
                    if (tag == 10 || tag == 11) {
                        methodRefs.add(new int[]{first, second});
                    }
                    break;
                case 12:
                    nameAndTypes.put(i, new int[]{in.readUnsignedShort(), in.readUnsignedShort()});
                    break;
                case 5: case 6:
                    in.readLong();
                    i++;
                    break;
                case 7:
                    classNames.put(i, in.readUnsignedShort());
                    break;
                case 8: case 16: case 19: case 20:
                    in.readUnsignedShort();
                    break;
                case 15:
                    in.readUnsignedByte();
                    in.readUnsignedShort();
                    break;
                default:
                    throw new IOException("unknown constant pool tag " + tag);
            }
        }
        List<String> found = new ArrayList<>();
        for (int[] ref : methodRefs) {
            String owner = utf8.get(classNames.get(ref[0]));
            int[] nameAndType = nameAndTypes.get(ref[1]);
            String name = utf8.get(nameAndType[0]);
            String descriptor = utf8.get(nameAndType[1]);
            if (owner != null && owner.startsWith("java/nio/") && owner.endsWith("Buffer")
                    && COVARIANT_IN_JAVA_9.contains(name)
                    && descriptor.matches("\\(.*\\)Ljava/nio/\\w+Buffer;")) {
                found.add(owner + "." + name + ":" + descriptor);
            }
        }
        return found;
    }
}
