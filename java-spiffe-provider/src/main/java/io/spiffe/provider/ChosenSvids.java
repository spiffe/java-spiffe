package io.spiffe.provider;

import io.spiffe.svid.x509svid.X509Svid;

import java.lang.ref.Reference;
import java.lang.ref.ReferenceQueue;
import java.lang.ref.WeakReference;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static io.spiffe.provider.SpiffeProviderConstants.DEFAULT_ALIAS;

/**
 * Remembers which SVID each alias chosen by {@link SpiffeKeyManager} stands for, until the TLS stack has read both
 * its private key and its certificate chain.
 * <p>
 * The alias is all that ties the calls of one handshake together, and every alias has to equal
 * {@link SpiffeProviderConstants#DEFAULT_ALIAS}. So each choice returns a new {@code String}, which is looked up by
 * identity: equal aliases of other handshakes, or the constant itself, are not that choice. The reference to it is
 * weak because a TLS stack can drop an alias without reading both parts. Every call to the key manager releases the
 * SVIDs of dropped aliases that the garbage collector has found, so an idle key manager can keep one until its next
 * call.
 */
final class ChosenSvids {

    enum Part { PRIVATE_KEY, CERTIFICATE_CHAIN }

    // Grouped by the identity hash of the alias, which two aliases can share. The alias itself tells them apart.
    final Map<Integer, List<Choice>> choices = new HashMap<>();
    private final ReferenceQueue<String> droppedAliases = new ReferenceQueue<>();

    synchronized void releaseDropped() {
        Reference<? extends String> dropped;
        while ((dropped = droppedAliases.poll()) != null) {
            remove((Choice) dropped);
        }
    }

    synchronized String choose(final X509Svid svid) {
        final String alias = new String(DEFAULT_ALIAS);
        final Choice choice = new Choice(alias, droppedAliases, svid);
        choices.computeIfAbsent(choice.identityHash, hash -> new ArrayList<>(1)).add(choice);
        return alias;
    }

    /**
     * Returns the SVID that was chosen with this instance of the alias, or null if there is none or both of its parts
     * have been read.
     */
    synchronized X509Svid read(final String alias, final Part part) {
        final List<Choice> candidates =
                choices.getOrDefault(System.identityHashCode(alias), Collections.emptyList());
        for (final Choice choice : candidates) {
            // Comparing the alias also keeps it reachable, so it can't be collected during its last lookup.
            if (choice.get() == alias) {
                choice.unread.remove(part);
                if (choice.unread.isEmpty()) {
                    remove(choice);
                }
                return choice.svid;
            }
        }
        return null;
    }

    // Doesn't need the alias, which is gone when a dropped choice is removed.
    private void remove(final Choice choice) {
        choices.computeIfPresent(choice.identityHash, (hash, sameHash) -> {
            sameHash.remove(choice);
            return sameHash.isEmpty() ? null : sameHash;
        });
    }

    static final class Choice extends WeakReference<String> {
        private final int identityHash;
        private final X509Svid svid;
        private final Set<Part> unread = EnumSet.allOf(Part.class);

        private Choice(final String alias, final ReferenceQueue<String> queue, final X509Svid svid) {
            super(alias, queue);
            this.identityHash = System.identityHashCode(alias);
            this.svid = svid;
        }
    }
}
