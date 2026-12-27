package com.phishbust.url.service;

import com.phishbust.common.enums.AnalysisStatus;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import org.springframework.stereotype.Component;

/**
 * Enforces valid lifecycle state transitions for {@link AnalysisStatus}:
 * <ul>
 *   <li>{@code PENDING} → {@code ANALYZING}, {@code COMPLETED}, {@code FAILED}</li>
 *   <li>{@code ANALYZING} → {@code ANALYZING}, {@code COMPLETED}, {@code FAILED}</li>
 *   <li>{@code COMPLETED} → terminal (only idempotent no-op to {@code COMPLETED})</li>
 *   <li>{@code FAILED} → terminal (only idempotent no-op to {@code FAILED})</li>
 * </ul>
 */
@Component
public class AnalysisStateMachine {

    private static final Map<AnalysisStatus, Set<AnalysisStatus>> ALLOWED_TRANSITIONS;

    static {
        Map<AnalysisStatus, Set<AnalysisStatus>> map = new EnumMap<>(AnalysisStatus.class);
        map.put(AnalysisStatus.PENDING, EnumSet.of(
                AnalysisStatus.PENDING, AnalysisStatus.ANALYZING, AnalysisStatus.COMPLETED, AnalysisStatus.FAILED
        ));
        map.put(AnalysisStatus.ANALYZING, EnumSet.of(
                AnalysisStatus.ANALYZING, AnalysisStatus.COMPLETED, AnalysisStatus.FAILED
        ));
        map.put(AnalysisStatus.COMPLETED, EnumSet.of(AnalysisStatus.COMPLETED));
        map.put(AnalysisStatus.FAILED, EnumSet.of(AnalysisStatus.FAILED));
        ALLOWED_TRANSITIONS = Map.copyOf(map);
    }

    public boolean isValidTransition(AnalysisStatus from, AnalysisStatus to) {
        if (from == null || to == null) {
            return false;
        }
        return ALLOWED_TRANSITIONS.getOrDefault(from, Set.of()).contains(to);
    }

    public void validateTransition(AnalysisStatus from, AnalysisStatus to) {
        Objects.requireNonNull(from, "Current status must not be null");
        Objects.requireNonNull(to, "Target status must not be null");
        if (!isValidTransition(from, to)) {
            throw new IllegalStateException(
                    "Invalid analysis status transition from " + from + " to " + to + "."
            );
        }
    }
}
