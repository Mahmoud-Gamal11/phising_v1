package com.phishbust.common.enums;

/**
 * Final user-facing verdict produced by an analysis workflow.
 */
public enum DecisionStatus {
    SAFE,
    SUSPICIOUS,
    DANGEROUS,
    COULD_NOT_VERIFY
}
