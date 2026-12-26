package com.phishbust.url.lexical;

/**
 * Replaceable abstraction for determining how many trailing labels of a hostname belong to
 * its public suffix (e.g., {@code com} = 1, {@code co.uk} = 2).
 *
 * <p>Implementations must operate strictly offline (no network or DNS calls).
 */
public interface PublicSuffixResolver {

    /**
     * Returns the number of trailing domain labels that form the public suffix for the given
     * normalized lowercase hostname (without trailing dot).
     *
     * @param normalizedHost lowercase ASCII/Punycode hostname
     * @return number of public suffix labels (at least 1 for multi-label domains, 0 for single-label hosts)
     */
    int countPublicSuffixLabels(String normalizedHost);
}
