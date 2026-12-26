package com.phishbust.common.enums;

/**
 * Lifecycle state of a security analysis task.
 * Shared across URL analysis and future analysis modules (e.g., Email, AI).
 */
public enum AnalysisStatus {
    PENDING,
    ANALYZING,
    COMPLETED,
    FAILED
}
